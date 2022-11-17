/****************************************************************************
**
** SPDX-License-Identifier: BSD-2-Clause-Patent
**
** SPDX-FileCopyrightText: Copyright (c) 2022 SoftAtHome
**
** Redistribution and use in source and binary forms, with or
** without modification, are permitted provided that the following
** conditions are met:
**
** 1. Redistributions of source code must retain the above copyright
** notice, this list of conditions and the following disclaimer.
**
** 2. Redistributions in binary form must reproduce the above
** copyright notice, this list of conditions and the following
** disclaimer in the documentation and/or other materials provided
** with the distribution.
**
** Subject to the terms and conditions of this license, each
** copyright holder and contributor hereby grants to those receiving
** rights under this license a perpetual, worldwide, non-exclusive,
** no-charge, royalty-free, irrevocable (except for failure to
** satisfy the conditions of this license) patent license to make,
** have made, use, offer to sell, sell, import, and otherwise
** transfer this software, where such license applies only to those
** patent claims, already acquired or hereafter acquired, licensable
** by such copyright holder or contributor that are necessarily
** infringed by:
**
** (a) their Contribution(s) (the licensed copyrights of copyright
** holders and non-copyrightable additions of contributors, in
** source or binary form) alone; or
**
** (b) combination of their Contribution(s) with the work of
** authorship to which such Contribution(s) was added by such
** copyright holder or contributor, if, at the time the Contribution
** is added, such addition causes such combination to be necessarily
** infringed. The patent license shall not apply to any other
** combinations which include the Contribution.
**
** Except as expressly stated above, no rights or licenses from any
** copyright holder or contributor is granted under this license,
** whether expressly, by implication, estoppel or otherwise.
**
** DISCLAIMER
**
** THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND
** CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
** INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
** MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
** DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR
** CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
** SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
** LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF
** USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED
** AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
** LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
** ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
** POSSIBILITY OF SUCH DAMAGE.
**
****************************************************************************/
#include <stdlib.h>
#include <stdio.h>
#include <setjmp.h>
#include <stdarg.h>
#include <cmocka.h>
#include <string.h>

#include <mock.h>

#include <packet-interception/comm-config-controller.h>
#include <packet-interception/variant_packet_data.h>

#include "mod_comm_ctrl_mock.h"

static config_response_cb response_cb;
static void* config_userdata = NULL;

void mock_config_reply(int id, int group, int verd, int mark, int mask, int connmark, int connmark_mask) {
    packet_id_t packet_id;
    packet_verdict_t verdict;

    packet_id.id = id;
    packet_id.group = group;

    verdict.verdict = verd;
    verdict.mark = mark;
    verdict.mark_mask = mask;
    verdict.connmark = connmark;
    verdict.connmark_mask = connmark_mask;

    response_cb(&packet_id, &verdict, config_userdata);
}

static bool mock_config_send(void* priv, packet_id_t* packet_id, amxc_var_t* data) {
    uint32_t id = 0;
    uint32_t group = 0;
    uint16_t* priv_data = (uint16_t*) priv;

    assert_non_null(priv_data);
    assert_non_null(packet_id);

    id = packet_id->id;
    group = packet_id->group;

    check_expected(id);
    check_expected(group);
    assert_non_null(data);

    return true;
}

static bool mock_config_enable_disable(void* priv) {
    uint16_t* data = (uint16_t*) priv;
    assert_non_null(data);

    return true;
}

static void* mock_config_create(amxd_object_t* object, UNUSED amxo_parser_t* parser, UNUSED config_response_cb cb, void* userdata) {
    check_expected(object);
    check_expected(userdata);

    assert_non_null(object);
    assert_non_null(userdata);

    response_cb = cb;
    config_userdata = userdata;

    uint16_t* data = calloc(1, sizeof(uint16_t));
    return data;
}

static void mock_config_delete(void* priv) {
    uint16_t* data = (uint16_t*) priv;

    check_expected(data);
    assert_non_null(data);

    free(data);
}

static comm_config_controller_t mock_ctrl = {
    .name = "mock",
    .config_create = mock_config_create,
    .config_delete = mock_config_delete,
    .config_enable = mock_config_enable_disable,
    .config_disable = mock_config_enable_disable,
    .config_send = mock_config_send
};

void comm_ctrl_mock_register(void) {
    assert_int_equal(comm_config_ctrl_register(&mock_ctrl), 1);
}

void comm_ctrl_mock_deregister(void) {
    comm_config_ctrl_deregister(&mock_ctrl);
}
