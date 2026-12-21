/*
 * This file is part of GyroidOS
 * Copyright(c) 2013 - 2020 Fraunhofer AISEC
 * Fraunhofer-Gesellschaft zur Förderung der angewandten Forschung e.V.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms and conditions of the GNU General Public License,
 * version 2 (GPL 2), as published by the Free Software Foundation.
 *
 * This program is distributed in the hope it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE. See the GPL 2 license for more details.
 *
 * You should have received a copy of the GNU General Public License along with
 * this program; if not, see <http://www.gnu.org/licenses/>
 *
 * The full GNU General Public License is included in this distribution in
 * the file called "COPYING".
 *
 * Contact Information:
 * Fraunhofer AISEC <gyroidos@aisec.fraunhofer.de>
 */

#define MOD_NAME "c_run"

#define _GNU_SOURCE
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <fcntl.h>
#include <pty.h>
#include <termios.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <linux/limits.h>
#include <linux/sockios.h>
#include <sched.h>
#include <sys/mman.h>

//#define LOGF_LOG_MIN_PRIO LOGF_PRIO_TRACE
#include <macro.h>

#include "common/audit.h"
#include "common/mem.h"
#include "common/dir.h"
#include "common/file.h"
#include "common/fd.h"
#include "common/event.h"
#include "common/proc.h"
#include "common/ns.h"
#include "container.h"
#include "cmld.h"
#include "control.h"

#define CLONE_STACK_SIZE 8192

/*
 * pty read buffer size; large enough to hold a full-screen redraw in one
 * chunk so terminals stay snappy under vim/less.
 */
#define SESSION_BUF_SIZE (64 * 1024)
/* reads per output callback, so a chatty command cannot starve the event loop */
#define SESSION_READS_PER_CALL 16

extern logf_handler_t *cml_daemon_logfile_handler;

/* default command of a persistent attach session created without a command */
#define C_RUN_ATTACH_DEFAULT_CMD "/bin/sh"

typedef struct c_run {
	container_t *container;
	list_t *sessions;
	struct c_run_session *attach_session; /* the single persistent attach session, or NULL */
} c_run_t;

/*
 * An exec session. cmld owns it alone: c_run forwards the command's pty output
 * to the attached control client itself (or discards it while detached) and
 * writes the client's input to the pty. The session is freed only from the
 * SIGCHLD handler, i.e., outside of any epoll batch.
 */
typedef struct c_run_session {
	c_run_t *run; /* NULL once the container was cleaned up */
	int fd;	      /* attached control client, -1 if none */
	pid_t active_exec_pid;
	int pty_master;
	char *pty_slave_name;
	int pty_slave_fd;
	event_io_t *pty_master_io; /* forwards or discards the command's output */
	bool persistent;	   /* attach session: survives client disconnect */
	bool cleaned_up;	   /* io unregistered, fds closed; callbacks must bail */
	int create_pty;
	char *cmd;
	ssize_t argc;
	char **argv;
	char *env_term;
	int seccomp_sock_cmld;
	int seccomp_sock_child;
} c_run_session_t;

// sent by cmld to the exec child once the seccomp notifier is attached
#define C_RUN_SECCOMP_SYNC_MSG_OK 1

#if !defined(__GLIBC__)
#include <sys/syscall.h>

static int
close_range(unsigned int first, unsigned int last, int flags)
{
	return syscall(SYS_close_range, first, last, flags);
}
#endif

static void *
c_run_new(compartment_t *compartment)
{
	ASSERT(compartment);
	IF_NULL_RETVAL(compartment_get_extension_data(compartment), NULL);

	c_run_t *run = mem_new0(c_run_t, 1);
	run->container = compartment_get_extension_data(compartment);

	run->sessions = NULL;
	return run;
}

static c_run_session_t *
c_run_session_new(c_run_t *run, int create_pty, char *cmd, ssize_t argc, char **argv, char *term,
		  int session_fd)
{
	if (argv == NULL || argc < 1) {
		ERROR("No command was specified to execute.");
		return NULL;
	}

	// socketpair to receive the seccomp notify fd number from the exec child
	int sfd[2];

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sfd)) {
		ERROR_ERRNO("Could not create socketpair for seccomp notify fd handover!");
		return NULL;
	}

	c_run_session_t *session = mem_new0(c_run_session_t, 1);
	session->fd = session_fd;
	session->run = run;
	session->pty_master = -1;
	session->active_exec_pid = -1;
	session->pty_slave_name = NULL;
	session->pty_slave_fd = -1;
	session->pty_master_io = NULL;
	session->seccomp_sock_cmld = sfd[0];
	session->seccomp_sock_child = sfd[1];

	session->cmd = mem_strdup(cmd);
	session->argc = argc;
	session->create_pty = create_pty;
	session->env_term = term ? mem_printf("TERM=%s", term) : NULL;

	ssize_t i = 0;
	size_t total_len = ADD_WITH_OVERFLOW_CHECK(session->argc, (size_t)1);
	total_len = MUL_WITH_OVERFLOW_CHECK(sizeof(char *), total_len);
	session->argv = mem_alloc0(total_len);

	while (i < argc) {
		TRACE("Got argument: %s", argv[i]);
		session->argv[i] = mem_strdup(argv[i]);
		i++;
	}
	session->argv[i] = NULL;

	return session;
}

static void
c_run_session_free(c_run_session_t *session)
{
	ASSERT(session);
	// unregistered by c_run_session_cleanup(), only the object is left
	if (session->pty_master_io)
		event_io_free(session->pty_master_io);
	if (session->cmd)
		mem_free0(session->cmd);
	if (session->pty_slave_name)
		mem_free0(session->pty_slave_name);
	mem_free_array((void *)session->argv, session->argc);
	if (session->env_term)
		mem_free0(session->env_term);
	if (session->seccomp_sock_cmld != -1)
		close(session->seccomp_sock_cmld);
	if (session->seccomp_sock_child != -1)
		close(session->seccomp_sock_child);
	mem_free0(session);
}

static void
c_run_free(void *runp)
{
	c_run_t *run = runp;
	ASSERT(run);
	mem_free0(run);
}

/*
 * Tell the attached control client, if any, that its session ended and unbind
 * it. The client connection itself belongs to control.
 */
static void
c_run_session_end_client(c_run_session_t *session)
{
	if (session->fd == -1)
		return;

	control_send_exec_end(session->fd);
	session->fd = -1;
}

/*
 * Read the command's pending output from the pty master and forward it to the
 * attached client, or discard it while detached. Bounded per call, the io is
 * level triggered and fires again for the rest.
 */
static void
c_run_session_forward_output(c_run_session_t *session)
{
	uint8_t buf[SESSION_BUF_SIZE];

	for (int i = 0; i < SESSION_READS_PER_CALL; i++) {
		ssize_t n = read(session->pty_master, buf, sizeof(buf));
		if (n <= 0) {
			if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EIO)
				TRACE_ERRNO("Reading pty master of exec session failed");
			return;
		}
		if (session->fd != -1)
			control_send_exec_output(session->fd, (uint8_t *)buf, n);
	}
}

/*
 * Kill the command, unregister the output io and close the pty. May run from
 * a callback of the current epoll batch, thus the io is only unregistered;
 * a stale event for it bails on 'cleaned_up', and the object is freed with
 * the session from the SIGCHLD handler.
 */
static void
c_run_session_cleanup(c_run_session_t *session)
{
	IF_NULL_RETURN(session);

	if (session->active_exec_pid != -1) {
		TRACE("Cleanup exec'ed process: %d", session->active_exec_pid);

		if (!kill(session->active_exec_pid, SIGKILL)) {
			TRACE("Killed process injected by control run with PID: %d",
			      session->active_exec_pid);
		} else {
			TRACE("Failed to kill process inside container");
		}
	}

	if (session->cleaned_up)
		return;
	session->cleaned_up = true;

	if (session->pty_master_io)
		event_remove_io(session->pty_master_io);

	// this persistent attach session is going away; forget it in the module
	if (session->run && session->run->attach_session == session)
		session->run->attach_session = NULL;

	/*
	 * closing the last master reference hangs up the pty: the shell, which
	 * is session leader inside the pidns, and its jobs receive SIGHUP
	 */
	if (session->pty_master != -1) {
		TRACE("Closing PTY master: %d", session->pty_master);
		close(session->pty_master);
		session->pty_master = -1;
	}
	if (session->pty_slave_fd != -1) {
		close(session->pty_slave_fd);
		session->pty_slave_fd = -1;
	}
}

/*
 * End all sessions but do not free. They are freed by their SIGCHLD
 * handlers once the killed exec helpers are reaped.
 */
static void
c_run_cleanup(void *runp, UNUSED bool is_rebooting)
{
	c_run_t *run = runp;
	ASSERT(run);

	TRACE("Called c_run cleanup");
	for (list_t *l = run->sessions; l; l = l->next) {
		c_run_session_t *session = l->data;
		c_run_session_end_client(session);
		c_run_session_cleanup(session);
		session->run = NULL;
	}
	list_delete(run->sessions);
	run->sessions = NULL;
	run->attach_session = NULL;
}

static int
do_clone(int (*func)(void *), unsigned long flags, void *data)
{
	int ret = 0;
	void *exec_stack = NULL;
	// Allocate node stack

	if (MAP_FAILED == (exec_stack = mmap(NULL, CLONE_STACK_SIZE, PROT_READ | PROT_WRITE,
					     MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0))) {
		WARN_ERRNO("Not enough memory for allocating c_run stack");
		return -1;
	}

	void *exec_stack_high = (void *)((const char *)exec_stack + CLONE_STACK_SIZE);

	ret = clone(func, exec_stack_high, flags, data);

	if (exec_stack && munmap(exec_stack, CLONE_STACK_SIZE) == -1)
		WARN("Could not unmap c_run exec_stack!");

	return ret;
}

static c_run_session_t *
c_run_find_session_by_fd(const c_run_t *run, int session_fd)
{
	for (list_t *l = run->sessions; l; l = l->next) {
		c_run_session_t *session = l->data;
		if (session_fd == session->fd)
			return session;
	}
	return NULL;
}

static int
c_run_write_exec_input(void *runp, const uint8_t *exec_input, size_t len, int session_fd)
{
	c_run_t *run = runp;
	ASSERT(run);

	c_run_session_t *session = c_run_find_session_by_fd(run, session_fd);
	if (!session) {
		ERROR("Session for fd=%d does not exist!", session_fd);
		return -1;
	}

	if (session->active_exec_pid == -1) {
		ERROR("Currently no process executing. Can't write input");
		return -1;
	}
	if (len == 0)
		return 0;

	// without a pty the command has no input channel from the client
	if (session->pty_master < 0) {
		TRACE("Exec session has no pty, dropping input");
		return len;
	}

	/*
	 * the pty master is non-blocking; if the command does not read its
	 * input and the pty buffer is full, report the partial write to the
	 * caller instead of stalling cmld or pretending the tail was delivered
	 */
	ssize_t total = 0;
	while ((size_t)total < len) {
		ssize_t n = write(session->pty_master, exec_input + total, len - total);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			return -1;
		}
		total += n;
	}
	return total;
}

static int
c_run_set_exec_winsize(void *runp, uint16_t rows, uint16_t cols, int session_fd)
{
	c_run_t *run = runp;
	ASSERT(run);

	c_run_session_t *session = c_run_find_session_by_fd(run, session_fd);
	if (!session) {
		ERROR("Session for fd=%d does not exist!", session_fd);
		return -1;
	}

	if (session->pty_master < 0)
		return -1;

	struct winsize ws = { .ws_row = rows, .ws_col = cols };
	if (ioctl(session->pty_master, TIOCSWINSZ, &ws) < 0) {
		WARN_ERRNO("Could not set winsize (%hu x %hu) on pty master", rows, cols);
		return -1;
	}
	return 0;
}

/*
 * The only place a session is freed. Signals are dispatched before the epoll
 * batch of an event loop iteration, so no stale io event can reach the session
 * afterwards.
 */
static void
c_run_sigchld_cb(UNUSED int signum, event_signal_t *sig, void *data)
{
	c_run_session_t *session = data;
	const char *desc =
		session->run ? container_get_description(session->run->container) : "(cleaned up)";

	/*
	 * Wait for the exec helper (active_exec_pid) only. The command itself
	 * runs as the helper's child inside the pidns and is reaped by the
	 * helper, which then exits with the command's status.
	 */
	int status = 0;
	pid_t pid = waitpid(session->active_exec_pid, &status, WNOHANG);
	if (pid == 0)
		return; // not our child that exited
	if (pid < 0) {
		WARN_ERRNO("Could not wait for exec helper %d of container %s",
			   session->active_exec_pid, desc);
	} else if (WIFEXITED(status)) {
		INFO("Exec'ed process in container %s terminated (status=%d)", desc,
		     WEXITSTATUS(status));
	} else if (WIFSIGNALED(status)) {
		INFO("Injected process in container %s killed by signal %d", desc,
		     WTERMSIG(status));
	} else {
		return; // stopped/continued
	}

	event_remove_signal(sig);
	event_signal_free(sig);
	session->active_exec_pid = -1;

	// forward what the command wrote before it exited, then end the client
	if (!session->cleaned_up && session->pty_master != -1)
		c_run_session_forward_output(session);
	c_run_session_end_client(session);

	if (session->run)
		session->run->sessions = list_remove(session->run->sessions, session);
	c_run_session_cleanup(session);
	c_run_session_free(session);
}

static int
c_run_join_container(c_run_t *run)
{
	ASSERT(run);

	if (audit_kernel_write_loginuid(container_audit_get_loginuid(run->container)) < 0) {
		ERROR("Could not set audit uid!");
		goto error;
	}
	if (container_add_pid_to_cgroups(run->container, getpid()) < 0) {
		ERROR("Could not join container cgroups!");
		goto error;
	}
	if (ns_join_all(container_get_pid(run->container), true) < 0) {
		ERROR("Could not set namespaces!");
		goto error;
	}
	if (container_setuid0(run->container)) {
		ERROR("Could not become root in userns!");
		goto error;
	}
	if (container_set_cap_current_process(run->container) < 0) {
		ERROR("Could set container caps!");
		goto error;
	}

	return 0;
error:
	return -1;
}

/*
 * Runs in the innermost child (the one that actually execs the shell), i.e.,
 * the one which is in the container's pid namespace. Only from here setsid()
 * and TIOCSCTTY produce a session/foreground process group inside the pidns,
 * as job control in the executed shell expects. Any failure is fatal: the
 * command must never run on cmld's inherited stdio.
 */
static void
do_pty_setup_in_child(c_run_session_t *session)
{
	if (!session->create_pty)
		return;

	/*
	 * the slave was opened by cmld before joining the container mnt ns
	 * (the pts host node is only visible there) and inherited down here
	 */
	if (session->pty_slave_fd < 0) {
		ERROR("[EXEC] pty slave fd not inherited into shell child");
		_exit(EXIT_FAILURE);
	}

	// setsid() also detaches from any controlling tty inherited from cmld
	if (setsid() < 0) {
		ERROR_ERRNO("[EXEC] setsid in shell child failed");
		_exit(EXIT_FAILURE);
	}

	// TIOCSCTTY makes our pgrp the tty's initial foreground process group
	if (ioctl(session->pty_slave_fd, TIOCSCTTY, 0) < 0) {
		ERROR_ERRNO("[EXEC] TIOCSCTTY in shell child failed");
		_exit(EXIT_FAILURE);
	}

	if (dup2(session->pty_slave_fd, STDIN_FILENO) < 0 ||
	    dup2(session->pty_slave_fd, STDOUT_FILENO) < 0 ||
	    dup2(session->pty_slave_fd, STDERR_FILENO) < 0) {
		ERROR_ERRNO("[EXEC] dup2 pty slave in shell child failed");
		_exit(EXIT_FAILURE);
	}
	if (session->pty_slave_fd > STDERR_FILENO)
		close(session->pty_slave_fd);
}

static int
do_exec(void *data)
{
	ASSERT(data);
	c_run_session_t *session = data;

	int notify_fd = container_exec_seccomp_install(session->run->container);
	IF_TRUE_GOTO(-1 == notify_fd, error);

	if (fd_write(session->seccomp_sock_child, (char *)&notify_fd, sizeof(notify_fd)) < 0) {
		ERROR_ERRNO("Could not send seccomp notify fd number to cmld");
		goto error;
	}

	// do not proceed before cmld has attached the notifier of our seccomp filter
	char msg = 0;
	if (fd_read(session->seccomp_sock_child, &msg, 1) != 1 ||
	    msg != C_RUN_SECCOMP_SYNC_MSG_OK) {
		ERROR("Seccomp notifier of exec'ed process not attached by cmld");
		goto error;
	}
	close(session->seccomp_sock_child);
	session->seccomp_sock_child = -1;

	IF_TRUE_GOTO(-1 == c_run_join_container(session->run), error);

	TRACE("[EXEC]: Executing command %s in process with PID: %d, PGID: %d, PPID: %d",
	      session->cmd, getpid(), getpgid(getpid()), getppid());

	/*
	 * fork again to also join the pidns, since setns does not switch the
	 * current process into the pidns but sets the childs to be created in
	 * the new ns. Only the inner child sets up the pty as its controlling
	 * terminal, so job control in the executed shell works.
	 */
	pid_t child = fork();
	if (child < 0) {
		ERROR_ERRNO("fork for pidns join failed");
		goto error;
	}
	if (child == 0) {
		/*
		 * cmld only knows this helper's pid; when it kills the helper on
		 * session cleanup, hang up the command as a closed terminal would
		 */
		if (prctl(PR_SET_PDEATHSIG, SIGHUP) < 0)
			WARN_ERRNO("Could not set parent death signal for %s", session->argv[0]);

		do_pty_setup_in_child(session);

		/*
		 * do not execute child if some of the main processes fds are still
		 * open to avoid data leaks
		 */
		if (close_range(STDERR_FILENO + 1, ~0U, 0) == -1) {
			ERROR_ERRNO("Could not close fds! Stopping to execute child!");
			_exit(EXIT_FAILURE);
		}
		logf_unregister(cml_daemon_logfile_handler);

		/*
		 * start from a clean environment: only PATH plus the client's
		 * TERM (if any), nothing inherited from cmld; a NULL env_term
		 * simply terminates the array early
		 */
		char *const envp[] = { "PATH=/usr/sbin:/usr/bin:/sbin:/bin", session->env_term,
				       NULL };
		execvpe(session->argv[0], session->argv, envp);
		_exit(127);
	}

	int status = 0;
	if (proc_waitpid(child, &status, 0) < 0) {
		ERROR_ERRNO("waitpid for shell child failed");
		_exit(EXIT_FAILURE);
	}
	_exit(WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status));

error:
	ERROR_ERRNO("An error occured while trying to execute command. Giving up...");
	_exit(EXIT_FAILURE);
}

/*
 * Output of the command: forward it verbatim to the attached client (or drop
 * it while detached). The payload is a raw pty byte stream carrying terminal
 * escape sequences and must not be reframed in any way. Pending data is read
 * before a hang-up is handled, so the last output is not lost.
 */
static void
c_run_cb_output(UNUSED int fd, unsigned events, event_io_t *io, void *data)
{
	ASSERT(data);
	c_run_session_t *session = data;

	// stale event in the current batch for an already cleaned up session
	IF_TRUE_RETURN(session->cleaned_up);

	c_run_session_forward_output(session);

	if (events & EVENT_IO_EXCEPT) {
		/*
		 * all slave fds are closed; the session ends once SIGCHLD
		 * reaps the exec helper. Self-free is safe, there is only one
		 * registration per fd.
		 */
		TRACE("Hang-up on pty master of exec session");
		event_remove_io(io);
		event_io_free(io);
		session->pty_master_io = NULL;
	}
}

/*
 * Runs in cmld directly after cloning the exec helper
 */
static int
c_run_seccomp_attach(c_run_session_t *session)
{
	int notify_fd = -1;
	int ret = -1;

	// close the child's end in cmld, so the read below hits EOF if the child dies early
	close(session->seccomp_sock_child);
	session->seccomp_sock_child = -1;

	if (sizeof(notify_fd) !=
	    fd_read(session->seccomp_sock_cmld, (char *)&notify_fd, sizeof(notify_fd))) {
		ERROR("Failed to receive seccomp notify fd number of exec'ed process");
		goto out;
	}

	// notify_fd == 0: syscall emulation is not active for this container
	if (0 != notify_fd && container_exec_seccomp_attach(session->run->container,
							    session->active_exec_pid, notify_fd)) {
		ERROR("Failed to attach seccomp notifier of exec'ed process");
		goto out;
	}

	// let the exec child proceed
	char msg = C_RUN_SECCOMP_SYNC_MSG_OK;
	if (fd_write(session->seccomp_sock_cmld, &msg, 1) != 1) {
		ERROR_ERRNO("Failed to send seccomp sync message to exec'ed process");
		goto out;
	}

	ret = 0;
out:
	// on error, the exec child reads EOF and exits
	close(session->seccomp_sock_cmld);
	session->seccomp_sock_cmld = -1;
	return ret;
}

static int
c_run_prepare_exec(c_run_session_t *session)
{
	// create new PTY
	if (session->create_pty) {
		TRACE("[EXEC] Starting to create new pty");

		int pty_master = 0;

		// CLOEXEC: the command must not inherit its own pty master
		if (-1 == (pty_master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC))) {
			ERROR("[EXEC] Failed to get new PTY master fd\n");
			goto error;
		}

		TRACE("Storing PTY master fd to c_run_t: %d", pty_master);
		session->pty_master = pty_master;

		if (0 != grantpt(pty_master)) {
			ERROR("Failed to grantpt()\n");
			goto error;
		}

		if (0 != unlockpt(pty_master)) {
			ERROR("Failed to unlockpt()\n");
			goto error;
		}

		//TODO get name to alloc sufficient memory?
		session->pty_slave_name = mem_alloc(100);

		ptsname_r(pty_master, session->pty_slave_name, 100);
		TRACE("Created new pty with fd: %i, slave name: %s\n", pty_master,
		      session->pty_slave_name);

		/*
		 * set sane default termios on the pty so the executed shell sees
		 * a functional line discipline (echo, canonical mode, ISIG on
		 * for ^C/^Z, ONLCR, etc.); the client sets its own tty to raw
		 * and forwards the input bytes verbatim
		 */
		struct termios tio;
		if (tcgetattr(pty_master, &tio) == 0) {
			tio.c_iflag |= ICRNL | IXON;
			tio.c_iflag &= ~IGNCR;
			tio.c_oflag |= OPOST | ONLCR;
			tio.c_lflag |=
				ECHO | ECHOE | ECHOK | ECHOKE | ECHOCTL | ISIG | ICANON | IEXTEN;
			tio.c_cflag |= CREAD;
			// control chars: ^C, ^\, DEL, ^U, ^D, ^Z
			tio.c_cc[VINTR] = 3;
			tio.c_cc[VQUIT] = 28;
			tio.c_cc[VERASE] = 127;
			tio.c_cc[VKILL] = 21;
			tio.c_cc[VEOF] = 4;
			tio.c_cc[VSUSP] = 26;
			tio.c_cc[VMIN] = 1;
			tio.c_cc[VTIME] = 0;
			tcsetattr(pty_master, TCSANOW, &tio);
		}

		fd_make_non_blocking(session->pty_master);

		/*
		 * open the pts slave right here in cmld (host mount ns);
		 * the container's mount ns has an empty /dev/pts, so any child
		 * that already joined it cannot open the slave by name
		 */
		// CLOEXEC is dropped by the dup2() onto stdio in the shell child
		session->pty_slave_fd =
			open(session->pty_slave_name, O_RDWR | O_NOCTTY | O_CLOEXEC);
		if (session->pty_slave_fd < 0) {
			ERROR_ERRNO("Failed to open pty slave %s", session->pty_slave_name);
			goto error;
		}

		// clone child to execute command
		TRACE("clone child process to execute command with PTY");
		session->active_exec_pid = do_clone(do_exec, SIGCHLD, (void *)session);

		if (session->active_exec_pid == -1) {
			TRACE("Failed to fork() ...\n");
			goto error;
		}

		// confine the exec'ed process with the container's seccomp filter
		IF_TRUE_GOTO(c_run_seccomp_attach(session) < 0, error);

		// the exec child inherited the slave fd; cmld no longer needs it
		close(session->pty_slave_fd);
		session->pty_slave_fd = -1;

		// forward output only once there is a child to serve
		DEBUG("Registering read callback for PTY master fd");
		session->pty_master_io =
			event_io_new(session->pty_master, EVENT_IO_READ | EVENT_IO_EXCEPT,
				     c_run_cb_output, session);
		event_add_io(session->pty_master_io);

		return 0;
	} else {
		TRACE("Executing without PTY");

		// clone child to execute command
		TRACE("Clone child process to execute command without PTY");
		session->active_exec_pid = do_clone(do_exec, SIGCHLD, (void *)session);

		if (session->active_exec_pid == -1) {
			TRACE("Failed to fork() ...\n");
			goto error;
		}

		// confine the exec'ed process with the container's seccomp filter
		IF_TRUE_GOTO(c_run_seccomp_attach(session) < 0, error);

		return 0;
	}

error:
	TRACE("An error occurred. Exiting...");
	return -1;
}

static bool
c_run_container_is_running(const c_run_t *run)
{
	switch (container_get_state(run->container)) {
	case COMPARTMENT_STATE_BOOTING:
	case COMPARTMENT_STATE_RUNNING:
	case COMPARTMENT_STATE_SETUP:
		return true;
	default:
		WARN("Container %s is not running thus no command could be exec'ed",
		     container_get_description(run->container));
		return false;
	}
}

/*
 * Register the session, clone the exec helper and install its SIGCHLD
 * handler. On error the session is cleaned up and freed.
 */
static int
c_run_session_start(c_run_t *run, c_run_session_t *session)
{
	/*
	 * one session per control connection: the connection is the session
	 * key, a second one could not be found on detach and would outlive it
	 */
	if (c_run_find_session_by_fd(run, session->fd)) {
		ERROR("Control connection %d already has an exec session", session->fd);
		c_run_session_free(session);
		return -1;
	}

	run->sessions = list_append(run->sessions, session);

	IF_TRUE_GOTO(c_run_prepare_exec(session) < 0, error);

	TRACE("Registering SIGCHLD handler for injected processes");
	event_signal_t *sig = event_signal_new(SIGCHLD, c_run_sigchld_cb, session);
	event_add_signal(sig);

	return 0;

error:
	TRACE("An error occurred.");
	run->sessions = list_remove(run->sessions, session);

	// no SIGCHLD handler is registered yet; reap the killed exec helper here
	pid_t pid = session->active_exec_pid;
	c_run_session_cleanup(session);
	if (pid > 0 && proc_waitpid(pid, NULL, 0) < 0)
		WARN_ERRNO("Could not reap exec helper %d", pid);

	c_run_session_free(session);
	return -1;
}

static int
c_run_exec_process(void *runp, int create_pty, char *cmd, ssize_t argc, char **argv, char *term,
		   int session_fd)
{
	c_run_t *run = runp;
	ASSERT(run);

	IF_FALSE_RETVAL(c_run_container_is_running(run), -1);

	ASSERT(cmd);
	TRACE("Trying to excute command \"%s\" inside container", cmd);

	c_run_session_t *session =
		c_run_session_new(run, create_pty, cmd, argc, argv, term, session_fd);
	IF_NULL_RETVAL(session, -1);

	return c_run_session_start(run, session);
}

static int
c_run_exec_attach(void *runp, char *cmd, ssize_t argc, char **argv, char *term, int session_fd)
{
	c_run_t *run = runp;
	ASSERT(run);

	IF_FALSE_RETVAL(c_run_container_is_running(run), -1);

	// reattach: rebind the existing persistent session to the new client
	if (run->attach_session) {
		c_run_session_t *session = run->attach_session;
		TRACE("Reattaching to persistent session of container %s",
		      container_get_description(run->container));

		c_run_session_t *bound = c_run_find_session_by_fd(run, session_fd);
		if (bound && bound != session) {
			ERROR("Control connection %d already has an exec session", session_fd);
			return -1;
		}

		/*
		 * take over from a still attached client: tell it its session
		 * ended. The output io now forwards to the new client.
		 */
		if (session->fd != -1 && session->fd != session_fd) {
			INFO("Attach session of container %s taken over by another client",
			     container_get_description(run->container));
			c_run_session_end_client(session);
		}

		session->fd = session_fd;
		if (session->env_term)
			mem_free0(session->env_term);
		session->env_term = term ? mem_printf("TERM=%s", term) : NULL;

		return 0;
	}

	// first attach: create the persistent session with a pty
	char *default_argv[] = { C_RUN_ATTACH_DEFAULT_CMD, NULL };
	if (!cmd) {
		cmd = C_RUN_ATTACH_DEFAULT_CMD;
		argv = default_argv;
		argc = 1;
	}
	TRACE("Creating persistent attach session \"%s\" in container %s", cmd,
	      container_get_description(run->container));

	c_run_session_t *session = c_run_session_new(run, 1, cmd, argc, argv, term, session_fd);
	IF_NULL_RETVAL(session, -1);

	session->persistent = true;
	if (c_run_session_start(run, session) < 0)
		return -1;
	run->attach_session = session;

	return 0;
}

static int
c_run_exec_detach(void *runp, int session_fd)
{
	c_run_t *run = runp;
	ASSERT(run);

	c_run_session_t *session = c_run_find_session_by_fd(run, session_fd);
	// no session bound to this connection; nothing to do
	IF_NULL_RETVAL(session, 0);

	// the connection is gone; from now on the output io discards
	session->fd = -1;

	// a still-running attach session survives the disconnect until reattached
	if (session->persistent) {
		DEBUG("Detaching persistent session of container %s",
		      container_get_description(run->container));
		return 0;
	}

	/*
	 * an ephemeral run ends with its client: kill the exec helper (its
	 * child gets SIGHUP by PDEATHSIG) and let SIGCHLD free the session
	 */
	TRACE("Killing ephemeral exec session on client disconnect");
	if (session->active_exec_pid != -1)
		kill(session->active_exec_pid, SIGKILL);

	return 0;
}

static compartment_module_t c_run_module = {
	.name = MOD_NAME,
	.compartment_new = c_run_new,
	.compartment_free = c_run_free,
	.compartment_destroy = NULL,
	.start_post_clone_early = NULL,
	.start_child_early = NULL,
	.start_pre_clone = NULL,
	.start_post_clone = NULL,
	.start_pre_exec = NULL,
	.start_post_exec = NULL,
	.start_child = NULL,
	.start_pre_exec_child_early = NULL,
	.start_pre_exec_child = NULL,
	.stop = NULL,
	.cleanup = c_run_cleanup,
	.join_ns = NULL,
};

static void INIT
c_run_init(void)
{
	// register this module in container.c
	container_register_compartment_module(&c_run_module);

	// register relevant handlers implemented by this module
	container_register_run_handler(MOD_NAME, c_run_exec_process);
	container_register_exec_attach_handler(MOD_NAME, c_run_exec_attach);
	container_register_exec_detach_handler(MOD_NAME, c_run_exec_detach);
	container_register_write_exec_input_handler(MOD_NAME, c_run_write_exec_input);
	container_register_set_exec_winsize_handler(MOD_NAME, c_run_set_exec_winsize);
}

static void DEINIT
c_run_deinit(void)
{
	// unregister handlers implemented by this module
	container_unregister_run_handler(MOD_NAME, c_run_exec_process);
	container_unregister_exec_attach_handler(MOD_NAME, c_run_exec_attach);
	container_unregister_exec_detach_handler(MOD_NAME, c_run_exec_detach);
	container_unregister_write_exec_input_handler(MOD_NAME, c_run_write_exec_input);
	container_unregister_set_exec_winsize_handler(MOD_NAME, c_run_set_exec_winsize);

	// unregister this module from container.c
	container_unregister_compartment_module(&c_run_module);
}
