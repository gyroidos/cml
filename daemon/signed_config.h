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

#ifndef SIGNED_CONFIG_H
#define SIGNED_CONFIG_H

/**
 * @file signed_config.h
 *
 * The signed config module bundles a serialized configuration (e.g. a GuestOS
 * or container config) with its signature and the certificate required to
 * verify that signature. On disk, a signed config with a given prefix is
 * stored as the three files <prefix>.conf, <prefix>.sig and <prefix>.cert.
 *
 * Signature and certificate are optional, which allows representing unsigned
 * configs as well.
 *
 * Functions taking a signed config never take ownership of it; the caller
 * remains responsible for freeing it.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "crypto.h"

typedef struct signed_config signed_config_t;

/**
 * Callback function for receiving the result of an asynchronous verification
 * of a signed config. sc is a copy of the verified signed config, which is
 * only valid for the duration of the callback.
 */
typedef void (*signed_config_verify_cb_t)(crypto_verify_result_t verify_result,
					  const signed_config_t *sc, void *data);

/**
 * Creates a new signed config from the given buffers. All buffers are copied.
 *
 * @param cfg buffer containing the config
 * @param cfg_len length of the config
 * @param sig buffer containing the signature on the config, may be NULL
 * @param sig_len length of the signature
 * @param cert buffer containing the certificate to verify the signature, may be NULL
 * @param cert_len length of the certificate
 * @return the new signed config or NULL on error
 */
signed_config_t *
signed_config_new(const uint8_t *cfg, size_t cfg_len, const uint8_t *sig, size_t sig_len,
		  const uint8_t *cert, size_t cert_len);

/**
 * Creates a new signed config by reading the files <prefix>.conf, <prefix>.sig
 * and <prefix>.cert. The config file is mandatory, a missing signature or
 * certificate file results in an unsigned config.
 *
 * @param prefix path prefix of the files
 * @return the new signed config or NULL on error
 */
signed_config_t *
signed_config_new_from_files(const char *prefix);

/**
 * Frees the given signed config. sc may be NULL.
 */
void
signed_config_free(signed_config_t *sc);

/**
 * Returns the config buffer of the signed config and stores its length in len.
 */
const uint8_t *
signed_config_get_cfg(const signed_config_t *sc, size_t *len);

/**
 * Returns the signature buffer of the signed config (or NULL if there is none)
 * and stores its length in len.
 */
const uint8_t *
signed_config_get_sig(const signed_config_t *sc, size_t *len);

/**
 * Returns the certificate buffer of the signed config (or NULL if there is none)
 * and stores its length in len.
 */
const uint8_t *
signed_config_get_cert(const signed_config_t *sc, size_t *len);

/**
 * Checks whether the signed config contains both a signature and a certificate.
 */
bool
signed_config_is_signed(const signed_config_t *sc);

/**
 * Returns the path of the config file for the given prefix, i.e. <prefix>.conf.
 * The returned string must be freed by the caller.
 */
char *
signed_config_cfg_file_new(const char *prefix);

/**
 * Writes the signed config to <prefix>.conf and, if present, its signature and
 * certificate to <prefix>.sig and <prefix>.cert.
 *
 * @return 0 on success, -1 on error
 */
int
signed_config_write(const signed_config_t *sc, const char *prefix);

/**
 * Removes the files <prefix>.conf, <prefix>.sig and <prefix>.cert.
 */
void
signed_config_unlink(const char *prefix);

/**
 * Requests the scd to verify the signature on the config, waits for the result
 * and directly returns it. Unsigned configs result in VERIFY_ERROR.
 *
 * @param sc the signed config to verify
 * @param hashalgo the hash algorithm to use
 * @return the result of the verification
 */
crypto_verify_result_t
signed_config_verify_block(const signed_config_t *sc, crypto_hashalgo_t hashalgo);

/**
 * Requests the scd to verify the signature on the config and reports the result
 * to the given callback. The signed config is copied, i.e., the caller may free
 * sc right after this function returns. On error, the callback is not called.
 *
 * @param sc the signed config to verify
 * @param hashalgo the hash algorithm to use
 * @param cb the callback to receive the result
 * @param data custom data parameter to pass to the callback
 * @return 0 if the verification request was sent and the callback is expected to be called, -1 otherwise
 */
int
signed_config_verify(const signed_config_t *sc, crypto_hashalgo_t hashalgo,
		     signed_config_verify_cb_t cb, void *data);

#endif /* SIGNED_CONFIG_H */
