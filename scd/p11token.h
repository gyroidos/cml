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

#ifndef P11TOKEN_H
#define P11TOKEN_H

#include <stdbool.h>
#include <stddef.h>
#include "token.h"

typedef struct p11token p11token_t;

/**
 * Initializes a PKCS#11 token backed by the given PKCS#11 module.
 * The module is looked up by its file name in SCD_PKCS11_MODULES (set at build
 * time), a colon-separated list of full module paths; the first entry with
 * exactly this file name is used. A module that is not listed is rejected.
 * @param token ptr for scd token
 * @param ops ptr to store token operation callbacks
 * @param module_name file name of the PKCS#11 module (e.g. libsofthsm2.so), without path
 * @return pointer to the p11token structure on success or NULL on error
 */
void *
p11token_new(token_t *token, token_operations_t **ops, const char *module_name);

#endif // P11TOKEN_H
