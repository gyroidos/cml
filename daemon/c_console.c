/*
 * This file is part of GyroidOS
 * Copyright(c) 2013 - 2026 Fraunhofer AISEC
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

/**
 * @file c_console.c
 *
 * This module provides a per-container console. A pty is allocated at
 * container start and its slave is mounted as the container's /dev/console, so
 * the container's init and getty use it as their console. The master is held
 * by cmld, which forwards its output to an attached control client and
 * discards it while none is attached. This lets a client reconnect to the
 * running console across disconnects.
 */

#define _GNU_SOURCE

#define MOD_NAME "c_console"

#include "container.h"
#include "control.h"
#include "mount_idmapped.h"

#include "common/macro.h"
#include "common/mem.h"
#include "common/file.h"
#include "common/event.h"
#include "common/fd.h"

#include <unistd.h>
#include <stdlib.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <termios.h>

/* large enough to hold a full-screen redraw in one chunk */
#define C_CONSOLE_BUF_SIZE (64 * 1024)
/* reads per output callback, so a chatty console cannot starve the event loop */
#define C_CONSOLE_READS_PER_CALL 16

typedef struct c_console {
	container_t *container;
	int master; /* console pty master held by cmld, -1 if unavailable */
	char *slave_name;
	int attached_fd;       /* attached control client, -1 if none */
	event_io_t *output_io; /* forwards or discards console output */
	int slave_tree_fd; /* detached mount of the slave, moved onto the child's /dev/console */
	int slave_fd;	   /* slave held open by cmld, so the master never hangs up */
} c_console_t;

static void *
c_console_new(compartment_t *compartment)
{
	ASSERT(compartment);
	IF_NULL_RETVAL(compartment_get_extension_data(compartment), NULL);

	c_console_t *console = mem_new0(c_console_t, 1);
	console->container = compartment_get_extension_data(compartment);
	console->master = -1;
	console->attached_fd = -1;
	console->slave_tree_fd = -1;
	console->slave_fd = -1;

	return console;
}

static void
c_console_free(void *consolep)
{
	c_console_t *console = consolep;
	ASSERT(console);

	if (console->slave_name)
		mem_free0(console->slave_name);
	// unregistered at cleanup at the latest, only the object is left
	if (console->output_io)
		event_io_free(console->output_io);
	mem_free0(console);
}

/*
 * Tell the attached control client, if any, that its console session ended
 * and unbind it. The client connection itself belongs to control.
 */
static void
c_console_end_client(c_console_t *console)
{
	if (console->attached_fd == -1)
		return;

	control_send_exec_end(console->attached_fd);
	console->attached_fd = -1;
}

/*
 * Forwards console output verbatim to the attached client and discards it
 * while none is attached, so the container's init never blocks writing to its
 * console. Pending data is read before a hang-up is handled.
 */
static void
c_console_output_cb(int fd, unsigned events, event_io_t *io, void *data)
{
	c_console_t *console = data;
	ASSERT(console);

	// stale event in the current epoll batch after cleanup
	IF_TRUE_RETURN(io != console->output_io);

	uint8_t buf[C_CONSOLE_BUF_SIZE];
	for (int i = 0; i < C_CONSOLE_READS_PER_CALL; i++) {
		ssize_t n = read(fd, buf, sizeof(buf));
		if (n <= 0)
			break;
		if (console->attached_fd != -1)
			control_send_exec_output(console->attached_fd, buf, n);
	}

	if (events & EVENT_IO_EXCEPT) {
		TRACE("Hang-up on console master fd %d", fd);
		c_console_end_client(console);
		// self-free is safe, there is only one registration per fd
		event_remove_io(io);
		event_io_free(io);
		console->output_io = NULL;
	}
}

static void
c_console_output_free_cb(event_timer_t *timer, void *data)
{
	event_io_t *io = data;
	ASSERT(io);

	event_remove_timer(timer);
	event_timer_free(timer);
	event_io_free(io);
}

static void
c_console_close_slave_tree(c_console_t *console)
{
	if (console->slave_tree_fd < 0)
		return;

	close(console->slave_tree_fd);
	console->slave_tree_fd = -1;
}

/*
 * Allocate the console pty in cmld (host mount ns) before the container's
 * child is cloned. The child inherits a detached mount of the slave and moves
 * it onto its /dev/console (c_console_start_pre_exec_child()), so there is no
 * console mount in the host mount ns and no dependency on mount propagation.
 */
static int
c_console_start_pre_clone(void *consolep)
{
	c_console_t *console = consolep;
	ASSERT(console);

	/*
	 * a KVM container's child does not pivot into the container's root,
	 * its /dev is the host's; the guest has its own console anyway
	 */
	if (container_get_type(console->container) == CONTAINER_TYPE_KVM)
		return 0;

	console->master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
	if (console->master < 0) {
		ERROR_ERRNO("Could not allocate console pty for %s",
			    container_get_description(console->container));
		return -COMPARTMENT_ERROR_CONSOLE;
	}
	if (grantpt(console->master) < 0 || unlockpt(console->master) < 0) {
		ERROR_ERRNO("Could not grant/unlock console pty for %s",
			    container_get_description(console->container));
		goto err;
	}

	char slave_name[100];
	if (ptsname_r(console->master, slave_name, sizeof(slave_name)) != 0) {
		ERROR_ERRNO("Could not get console pty slave name");
		goto err;
	}

	/*
	 * give the slave to the container's root in its user namespace so init
	 * can open /dev/console; grantpt() set it to cmld's (host) root. c_user
	 * already set up the uid in its start_pre_clone hook.
	 */
	int uid = container_get_uid(console->container);
	if (chown(slave_name, uid, uid) < 0)
		WARN_ERRNO("Could not chown console pty slave %s", slave_name);

	/*
	 * Detached mount of the slave, taken by path: an open_tree() on an
	 * already opened slave fd cannot be moved into the child's mount ns.
	 */
	console->slave_tree_fd =
		open_tree(AT_FDCWD, slave_name, OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
	if (console->slave_tree_fd < 0) {
		ERROR_ERRNO("Could not clone console pty slave %s", slave_name);
		goto err;
	}

	/*
	 * keep the slave open for the container's lifetime: otherwise the
	 * master hangs up whenever the last slave fd in the container is
	 * closed (getty respawn, init reopening /dev/console) and the console
	 * stops being drained
	 */
	console->slave_fd = open(slave_name, O_RDWR | O_NOCTTY | O_CLOEXEC);
	if (console->slave_fd < 0)
		WARN_ERRNO("Could not hold console pty slave %s open", slave_name);

	fd_make_non_blocking(console->master);
	console->slave_name = mem_strdup(slave_name);

	// consume output from the start so early boot output never blocks init
	console->output_io = event_io_new(console->master, EVENT_IO_READ | EVENT_IO_EXCEPT,
					  c_console_output_cb, console);
	event_add_io(console->output_io);

	DEBUG("Set up console pty (master fd %d, slave %s) for %s", console->master, slave_name,
	      container_get_description(console->container));

	return 0;
err:
	close(console->master);
	console->master = -1;
	return -COMPARTMENT_ERROR_CONSOLE;
}

/*
 * The child holds its own copy of the detached slave mount now, cmld's copy is
 * no longer needed.
 */
static int
c_console_start_post_clone(void *consolep)
{
	c_console_t *console = consolep;
	ASSERT(console);

	c_console_close_slave_tree(console);
	return 0;
}

static void
c_console_cleanup(void *consolep, UNUSED bool is_rebooting)
{
	c_console_t *console = consolep;
	ASSERT(console);

	c_console_end_client(console);

	// left over if the start failed before the child was cloned
	c_console_close_slave_tree(console);

	/*
	 * the output io refers to the master closed below; a restart creates a
	 * new one. Free it deferred, cleanup may run from a callback of an epoll
	 * batch which still holds a stale event for it.
	 */
	if (console->output_io) {
		event_remove_io(console->output_io);
		event_timer_t *timer =
			event_timer_new(0, 1, c_console_output_free_cb, console->output_io);
		event_add_timer(timer);
		console->output_io = NULL;
	}

	if (console->master >= 0) {
		close(console->master);
		console->master = -1;
	}
	if (console->slave_fd >= 0) {
		close(console->slave_fd);
		console->slave_fd = -1;
	}
	console->attached_fd = -1;
	if (console->slave_name) {
		mem_free0(console->slave_name);
		console->slave_name = NULL;
	}
}

/*
 * Runs in the container's child after c_vol's pivot_root and after cmld has
 * populated /dev. Moves the detached slave mount inherited from cmld onto
 * /dev/console. The mount lives in the child's mount ns only and goes away
 * with it, so cmld never has to unmount anything in the container's tree.
 */
static int
c_console_start_pre_exec_child(void *consolep)
{
	c_console_t *console = consolep;
	ASSERT(console);

	// no console pty (KVM container); keep whatever /dev/console there is
	IF_TRUE_RETVAL(console->slave_tree_fd < 0, 0);

	const char *console_path = "/dev/console";

	/*
	 * c_vol mounts the container's /dev MS_SHARED in cmld's mount ns.
	 * Without a user namespace the child's /dev stays a peer of it, so the
	 * console mount would propagate back to the host side and keep the
	 * container's root busy after stop. As slave, /dev still receives
	 * mounts from the host side but no longer sends them back.
	 */
	if (mount(NULL, "/dev", NULL, MS_SLAVE, NULL) < 0) {
		ERROR_ERRNO("Could not make /dev a slave mount");
		goto err;
	}

	// replace whatever /dev/console the /dev copy produced with the pty slave
	if (file_exists(console_path) && unlink(console_path) < 0) {
		ERROR_ERRNO("Could not remove existing %s", console_path);
		goto err;
	}
	if (file_touch(console_path) < 0) {
		ERROR_ERRNO("Could not create console mount target %s", console_path);
		goto err;
	}
	if (move_mount(console->slave_tree_fd, "", AT_FDCWD, console_path,
		       MOVE_MOUNT_F_EMPTY_PATH) < 0) {
		ERROR_ERRNO("Could not move console pty mount onto %s", console_path);
		goto err;
	}

	c_console_close_slave_tree(console);
	return 0;
err:
	c_console_close_slave_tree(console);
	return -COMPARTMENT_ERROR_CONSOLE;
}

static int
c_console_attach(void *consolep, int session_fd)
{
	c_console_t *console = consolep;
	ASSERT(console);

	if (console->master < 0 || !console->output_io) {
		ERROR("No console available for container %s",
		      container_get_description(console->container));
		return -1;
	}

	// take over from a still attached client: tell it its session ended
	if (console->attached_fd != -1 && console->attached_fd != session_fd) {
		INFO("Console of container %s taken over by another client",
		     container_get_description(console->container));
		c_console_end_client(console);
	}

	// the output io forwards to this client from now on
	console->attached_fd = session_fd;

	return 0;
}

static int
c_console_detach(void *consolep, int session_fd)
{
	c_console_t *console = consolep;
	ASSERT(console);

	// only the currently attached client detaches the console
	if (console->attached_fd != session_fd)
		return 0;

	// the output io discards from now on, so init does not block
	console->attached_fd = -1;

	return 0;
}

static bool
c_console_is_attached(void *consolep, int session_fd)
{
	c_console_t *console = consolep;
	ASSERT(console);

	return session_fd != -1 && console->attached_fd == session_fd;
}

static int
c_console_write_input(void *consolep, const uint8_t *input, size_t len, int session_fd)
{
	c_console_t *console = consolep;
	ASSERT(console);

	// only the attached client may inject input
	IF_TRUE_RETVAL(console->master < 0 || console->attached_fd != session_fd, -1);

	if (len == 0)
		return 0;

	size_t total = 0;
	while (total < len) {
		ssize_t n = write(console->master, input + total, len - total);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			// pty buffer full: the container is not reading its console
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			ERROR_ERRNO("Could not write input to console");
			return -1;
		}
		total += n;
	}

	return total;
}

static int
c_console_set_winsize(void *consolep, uint16_t rows, uint16_t cols, int session_fd)
{
	c_console_t *console = consolep;
	ASSERT(console);

	IF_TRUE_RETVAL(console->master < 0 || console->attached_fd != session_fd, -1);

	struct winsize ws = { .ws_row = rows, .ws_col = cols };
	if (ioctl(console->master, TIOCSWINSZ, &ws) < 0) {
		ERROR_ERRNO("Could not set console winsize (%hu x %hu)", rows, cols);
		return -1;
	}

	return 0;
}

static compartment_module_t c_console_module = {
	.name = MOD_NAME,
	.compartment_new = c_console_new,
	.compartment_free = c_console_free,
	.compartment_destroy = NULL,
	.start_post_clone_early = NULL,
	.start_child_early = NULL,
	.start_pre_clone = c_console_start_pre_clone,
	.start_post_clone = c_console_start_post_clone,
	.start_pre_exec = NULL,
	.start_post_exec = NULL,
	.start_child = NULL,
	.start_pre_exec_child_early = NULL,
	.start_pre_exec_child = c_console_start_pre_exec_child,
	.stop = NULL,
	.cleanup = c_console_cleanup,
	.join_ns = NULL,
};

static void INIT
c_console_init(void)
{
	// register this module in container.c
	container_register_compartment_module(&c_console_module);

	// register relevant handlers implemented by this module
	container_register_console_attach_handler(MOD_NAME, c_console_attach);
	container_register_console_detach_handler(MOD_NAME, c_console_detach);
	container_register_console_is_attached_handler(MOD_NAME, c_console_is_attached);
	container_register_console_write_input_handler(MOD_NAME, c_console_write_input);
	container_register_console_set_winsize_handler(MOD_NAME, c_console_set_winsize);
}

static void DEINIT
c_console_deinit(void)
{
	container_unregister_console_attach_handler(MOD_NAME, c_console_attach);
	container_unregister_console_detach_handler(MOD_NAME, c_console_detach);
	container_unregister_console_is_attached_handler(MOD_NAME, c_console_is_attached);
	container_unregister_console_write_input_handler(MOD_NAME, c_console_write_input);
	container_unregister_console_set_winsize_handler(MOD_NAME, c_console_set_winsize);

	container_unregister_compartment_module(&c_console_module);
}
