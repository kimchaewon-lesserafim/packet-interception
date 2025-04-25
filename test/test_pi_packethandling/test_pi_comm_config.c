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
#include <string.h>
#include <setjmp.h>
#include <stdarg.h>
#include <cmocka.h>

#include "ic_condition_mock.h"
#include "test_pi_comm_config.h"
#include "mock.h"
#include "test_setup.h"

#define TEST_COMM_CONFIG    "comm-config-test"
#define TEST_URI            "/tmp/test"

static void* priv = NULL;

void test_comm_config_dm_create(UNUSED void** state) {
    amxd_dm_t* dm = amxut_bus_dm();
    amxd_trans_t trans;
    amxc_var_t params;
    amxd_object_t* object = NULL;

    amxd_trans_init(&trans);
    amxc_var_init(&params);

    fprintf(stdout, "add PacketInterception.CommunicationConfig.Socket instance, status will be Disabled by default\n");
    amxd_trans_select_pathf(&trans, "PacketInterception.CommunicationConfig.Socket.");
    amxd_trans_add_inst(&trans, 0, TEST_COMM_CONFIG);
    amxd_trans_set_value(cstring_t, &trans, "URI", TEST_URI);
    amxd_trans_set_value(bool, &trans, "Event", false);

    assert_int_equal(amxd_trans_apply(&trans, dm), 0);
    amxut_bus_handle_events();
    amxd_trans_clean(&trans);
    object = amxd_dm_findf(amxut_bus_dm(), "PacketInterception.CommunicationConfig.Socket.1");
    assert_non_null(object);
    assert_int_equal(amxd_object_get_params(object, &params, amxd_dm_access_protected), 0);
    amxc_var_dump(&params, STDOUT_FILENO);
    assert_string_equal(GET_CHAR(&params, "Status"), "Disabled");

    priv = object->priv;
    test_ic_condition_add_comm_config((socket_config_t*) priv);

    amxd_trans_clean(&trans);
    amxc_var_clean(&params);
}

void test_comm_config_dm_enable(UNUSED void** state) {
    amxd_dm_t* dm = amxut_bus_dm();
    amxd_trans_t trans;
    amxc_var_t params;
    amxd_object_t* object = NULL;

    amxd_trans_init(&trans);
    amxc_var_init(&params);

    // Expect imtp listen connection to be added at test uri.
    expect_any(__wrap_imtp_connection_listen, icon);
    expect_string(__wrap_imtp_connection_listen, uri, TEST_URI);
    will_return(__wrap_imtp_connection_listen, 99);
    will_return(__wrap_imtp_connection_listen, 0);

    fprintf(stdout, "enable the PacketInterception.CommunicationConfig.Socket instance, expect status to be 'Enabled'\n");
    object = amxd_dm_findf(amxut_bus_dm(), "PacketInterception.CommunicationConfig.Socket.1");
    amxd_trans_select_object(&trans, object);
    amxd_trans_set_value(bool, &trans, "Enable", true);
    assert_int_equal(amxd_trans_apply(&trans, dm), 0);
    amxut_bus_handle_events();
    amxd_trans_clean(&trans);
    assert_int_equal(amxd_object_get_params(object, &params, amxd_dm_access_protected), 0);
    amxc_var_dump(&params, STDOUT_FILENO);
    assert_string_equal(GET_CHAR(&params, "Status"), "Enabled");
    assert_false(GETP_BOOL(&params, "Connected"));

    amxd_trans_clean(&trans);
    amxc_var_clean(&params);
}

void test_comm_config_connect(UNUSED void** state) {
    amxd_object_t* object = NULL;
    amxc_var_t params;

    amxc_var_init(&params);

    // Expect imtp connection to be accepted and amxo connection added.
    expect_any(__wrap_imtp_connection_accept, icon);
    will_return(__wrap_imtp_connection_accept, 50);

    expect_value(__wrap_imtp_connection_get_con, fd, 50);

    // Expect imtp listen connection to be removed.
    expect_any(__wrap_imtp_connection_delete, icon);

    // Mock a process connecting to the listen socket.
    socket_accept_cb(0, priv);

    // Assert that datamodel parameter connected is set.
    object = amxd_dm_findf(amxut_bus_dm(), "PacketInterception.CommunicationConfig.Socket.1");
    assert_int_equal(amxd_object_get_params(object, &params, amxd_dm_access_protected), 0);
    assert_true(GETP_BOOL(&params, "Connected"));

    // Check that a second connect will not trigger anything.
    socket_accept_cb(99, priv);

    amxc_var_clean(&params);
}


void test_comm_config_dm_delete(UNUSED void** state) {
    amxd_dm_t* dm = amxut_bus_dm();
    amxd_trans_t trans;

    amxd_trans_init(&trans);

    fprintf(stdout, "delete instance, allocated memory should be freed\n");
    amxd_trans_select_pathf(&trans, "PacketInterception.CommunicationConfig.Socket.");
    amxd_trans_del_inst(&trans, 0, TEST_COMM_CONFIG);
    assert_int_equal(amxd_trans_apply(&trans, dm), 0);
    amxut_bus_handle_events();
    amxd_trans_clean(&trans);

    fprintf(stdout, "cleanup\n");
}

void* comm_config_get_priv(void) {
    return priv;
}
