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

#include "signed_config.h"

#include "common/macro.h"
#include "common/mem.h"
#include "common/file.h"
#include "common/protobuf.h"

#include <errno.h>
#include <limits.h>
#include <unistd.h>

#define SIGNED_CONFIG_CFG_EXT ".conf"
#define SIGNED_CONFIG_SIG_EXT ".sig"
#define SIGNED_CONFIG_CERT_EXT ".cert"

struct signed_config {
	uint8_t *cfg;
	size_t cfg_len;
	uint8_t *sig;
	size_t sig_len;
	uint8_t *cert;
	size_t cert_len;
};

struct signed_config_verify_ctx {
	signed_config_t *sc;
	signed_config_verify_cb_t cb;
	void *data;
};

/******************************************************************************/

signed_config_t *
signed_config_new(const uint8_t *cfg, size_t cfg_len, const uint8_t *sig, size_t sig_len,
		  const uint8_t *cert, size_t cert_len)
{
	IF_TRUE_RETVAL_ERROR(!cfg || !cfg_len, NULL);

	signed_config_t *sc = mem_new0(signed_config_t, 1);

	sc->cfg = mem_memcpy(cfg, cfg_len);
	sc->cfg_len = cfg_len;

	if (sig_len && (sc->sig = mem_memcpy(sig, sig_len)))
		sc->sig_len = sig_len;

	if (cert_len && (sc->cert = mem_memcpy(cert, cert_len)))
		sc->cert_len = cert_len;

	return sc;
}

signed_config_t *
signed_config_new_from_files(const char *prefix)
{
	ASSERT(prefix);

	signed_config_t *sc = NULL;
	char *cfg_file = mem_printf("%s" SIGNED_CONFIG_CFG_EXT, prefix);
	char *sig_file = mem_printf("%s" SIGNED_CONFIG_SIG_EXT, prefix);
	char *cert_file = mem_printf("%s" SIGNED_CONFIG_CERT_EXT, prefix);

	sc = mem_new0(signed_config_t, 1);

	DEBUG("Loading signed config from %s", cfg_file);
	off_t cfg_len = file_size(cfg_file);
	IF_TRUE_GOTO_ERROR(cfg_len < 0, err);
	sc->cfg_len = (size_t)cfg_len;
	sc->cfg = mem_new0(unsigned char, sc->cfg_len);
	IF_TRUE_GOTO_ERROR(file_read(cfg_file, (char *)sc->cfg, sc->cfg_len) != (int)sc->cfg_len,
			   err);

	if (file_exists(sig_file)) {
		off_t sig_len = file_size(sig_file);
		IF_TRUE_GOTO_ERROR(sig_len < 0, err);
		sc->sig_len = (size_t)sig_len;
		sc->sig = mem_new0(unsigned char, sc->sig_len);
		IF_TRUE_GOTO_ERROR(
			file_read(sig_file, (char *)sc->sig, sc->sig_len) != (int)sc->sig_len, err);
	} else {
		DEBUG("No signature file %s", sig_file);
	}

	if (file_exists(cert_file)) {
		off_t cert_len = file_size(cert_file);
		IF_TRUE_GOTO_ERROR(cert_len < 0, err);
		sc->cert_len = (size_t)cert_len;
		sc->cert = mem_new0(unsigned char, sc->cert_len);
		IF_TRUE_GOTO_ERROR(file_read(cert_file, (char *)sc->cert, sc->cert_len) !=
					   (int)sc->cert_len,
				   err);
	} else {
		DEBUG("No certificate file %s", cert_file);
	}

	goto out;

err:
	signed_config_free(sc);
	sc = NULL;
out:
	mem_free0(cfg_file);
	mem_free0(sig_file);
	mem_free0(cert_file);
	return sc;
}

void
signed_config_free(signed_config_t *sc)
{
	IF_NULL_RETURN(sc);

	mem_free0(sc->cfg);
	mem_free0(sc->sig);
	mem_free0(sc->cert);
	mem_free0(sc);
}

const uint8_t *
signed_config_get_cfg(const signed_config_t *sc, size_t *len)
{
	ASSERT(sc);
	ASSERT(len);

	*len = sc->cfg_len;
	return sc->cfg;
}

const uint8_t *
signed_config_get_sig(const signed_config_t *sc, size_t *len)
{
	ASSERT(sc);
	ASSERT(len);

	*len = sc->sig_len;
	return sc->sig;
}

const uint8_t *
signed_config_get_cert(const signed_config_t *sc, size_t *len)
{
	ASSERT(sc);
	ASSERT(len);

	*len = sc->cert_len;
	return sc->cert;
}

bool
signed_config_is_signed(const signed_config_t *sc)
{
	ASSERT(sc);

	return sc->sig && sc->cert;
}

char *
signed_config_cfg_file_new(const char *prefix)
{
	ASSERT(prefix);

	return mem_printf("%s" SIGNED_CONFIG_CFG_EXT, prefix);
}

int
signed_config_write(const signed_config_t *sc, const char *prefix)
{
	ASSERT(sc);
	ASSERT(prefix);

	int ret = -1;
	char *cfg_file = mem_printf("%s" SIGNED_CONFIG_CFG_EXT, prefix);
	char *sig_file = mem_printf("%s" SIGNED_CONFIG_SIG_EXT, prefix);
	char *cert_file = mem_printf("%s" SIGNED_CONFIG_CERT_EXT, prefix);

	IF_TRUE_GOTO_ERROR(sc->cfg_len > SSIZE_MAX, out);
	IF_TRUE_GOTO_ERROR_ERRNO(file_write(cfg_file, (const char *)sc->cfg,
					    (ssize_t)sc->cfg_len) != (ssize_t)sc->cfg_len,
				 out);

	if (sc->sig) {
		ret = -2;
		IF_TRUE_GOTO_ERROR(sc->sig_len > SSIZE_MAX, out);
		IF_TRUE_GOTO_ERROR_ERRNO(file_write(sig_file, (const char *)sc->sig,
						    (ssize_t)sc->sig_len) != (ssize_t)sc->sig_len,
					 out);
	}

	if (sc->cert) {
		ret = -3;
		IF_TRUE_GOTO_ERROR(sc->cert_len > SSIZE_MAX, out);
		IF_TRUE_GOTO_ERROR_ERRNO(file_write(cert_file, (const char *)sc->cert,
						    (ssize_t)sc->cert_len) != (ssize_t)sc->cert_len,
					 out);
	}

	ret = 0;
out:
	mem_free0(cfg_file);
	mem_free0(sig_file);
	mem_free0(cert_file);
	return ret;
}

void
signed_config_unlink(const char *prefix)
{
	ASSERT(prefix);

	char *cfg_file = mem_printf("%s" SIGNED_CONFIG_CFG_EXT, prefix);
	char *sig_file = mem_printf("%s" SIGNED_CONFIG_SIG_EXT, prefix);
	char *cert_file = mem_printf("%s" SIGNED_CONFIG_CERT_EXT, prefix);

	if (unlink(cfg_file) < 0 && errno != ENOENT)
		WARN_ERRNO("Failed to remove file %s", cfg_file);
	if (unlink(sig_file) < 0 && errno != ENOENT)
		WARN_ERRNO("Failed to remove file %s", sig_file);
	if (unlink(cert_file) < 0 && errno != ENOENT)
		WARN_ERRNO("Failed to remove file %s", cert_file);

	mem_free0(cfg_file);
	mem_free0(sig_file);
	mem_free0(cert_file);
}

crypto_verify_result_t
signed_config_verify_block(const signed_config_t *sc, crypto_hashalgo_t hashalgo)
{
	ASSERT(sc);

	if (!signed_config_is_signed(sc)) {
		ERROR("Cannot verify unsigned config");
		return VERIFY_ERROR;
	}

	return crypto_verify_buf_block(sc->cfg, sc->cfg_len, sc->sig, sc->sig_len, sc->cert,
				       sc->cert_len, hashalgo);
}

static void
signed_config_verify_cb(crypto_verify_result_t verify_result, UNUSED unsigned char *data_buf,
			UNUSED size_t data_buf_len, UNUSED unsigned char *sig_buf,
			UNUSED size_t sig_buf_len, UNUSED unsigned char *cert_buf,
			UNUSED size_t cert_buf_len, UNUSED crypto_hashalgo_t hash_algo, void *data)
{
	struct signed_config_verify_ctx *ctx = data;
	ASSERT(ctx);

	ctx->cb(verify_result, ctx->sc, ctx->data);
	signed_config_free(ctx->sc);
	mem_free0(ctx);
}

int
signed_config_verify(const signed_config_t *sc, crypto_hashalgo_t hashalgo,
		     signed_config_verify_cb_t cb, void *data)
{
	ASSERT(sc);
	ASSERT(cb);

	if (!signed_config_is_signed(sc)) {
		ERROR("Cannot verify unsigned config");
		return -1;
	}

	struct signed_config_verify_ctx *ctx = mem_new0(struct signed_config_verify_ctx, 1);
	ctx->sc = signed_config_new(sc->cfg, sc->cfg_len, sc->sig, sc->sig_len, sc->cert,
				    sc->cert_len);
	ctx->cb = cb;
	ctx->data = data;

	if (crypto_verify_buf(sc->cfg, sc->cfg_len, sc->sig, sc->sig_len, sc->cert, sc->cert_len,
			      hashalgo, signed_config_verify_cb, ctx) < 0) {
		signed_config_free(ctx->sc);
		mem_free0(ctx);
		return -1;
	}

	return 0;
}
