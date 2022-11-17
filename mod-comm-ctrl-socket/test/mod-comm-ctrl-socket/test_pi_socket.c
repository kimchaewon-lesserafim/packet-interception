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

#include "mod-comm-ctrl-socket.h"

#include "test_pi_socket.h"
#include "mock.h"
#include <packet-interception/comm-config-controller.h>

#define TEST_URI      "/tmp/test"

static amxo_parser_t parser;
static socket_config_t* config = NULL;
static const char* odl_defs = "test_mod_comm_socket.odl";
static const char* odl_mib = "../../odl/socket.odl";
static uint16_t* userdata = NULL;

static bool socket_config_response_cb(packet_id_t* id, packet_verdict_t* verdict, void* userdata) {
    assert_non_null(id);
    assert_non_null(verdict);
    assert_non_null(userdata);

    check_expected(id->id);
    check_expected(id->group);

    check_expected(verdict->verdict);
    check_expected(verdict->mark);
    check_expected(verdict->mark_mask);

    check_expected(userdata);

    return true;
}


int test_setup(UNUSED void** state) {
    amxd_object_t* root_obj = NULL;
    amxd_dm_t* dm = mock_init_dm();
    int retval = 0;

    assert_int_equal(amxo_parser_init(&parser), 0);
    root_obj = amxd_dm_get_root(dm);
    assert_non_null(root_obj);

    retval = amxo_parser_parse_file(&parser, odl_mib, root_obj);
    printf("PARSER MESSAGE = %s\n", amxc_string_get(&parser.msg, 0));
    assert_int_equal(retval, 0);

    retval = amxo_parser_parse_file(&parser, odl_defs, root_obj);
    printf("PARSER MESSAGE = %s\n", amxc_string_get(&parser.msg, 0));
    assert_int_equal(retval, 0);

    userdata = calloc(1, sizeof(uint16_t));

    return 0;
}

int test_teardown(UNUSED void** state) {
    amxo_parser_clean(&parser);
    mock_cleanup_dm();
    free(userdata);

    return 0;
}

void test_socket_create(UNUSED void** state) {
    amxd_object_t* object = NULL;
    amxc_var_t params;

    amxc_var_init(&params);

    object = amxd_dm_findf(mock_get_dm(), "CommConfig");
    assert_non_null(object);
    assert_int_equal(amxd_object_get_params(object, &params, amxd_dm_access_protected), 0);
    amxc_var_dump(&params, STDOUT_FILENO);

    // Create a config and check it is not null.
    config = socket_config_create(object, &parser, socket_config_response_cb, userdata);
    assert_non_null(config);

    amxc_var_clean(&params);
}

void test_socket_delete(UNUSED void** state) {
    // Expect imtp accept connection to be removed.
    expect_any(__wrap_amxo_connection_remove, parser);
    expect_value(__wrap_amxo_connection_remove, fd, 50);

    expect_any(__wrap_imtp_connection_delete, icon);

    // Expect imtp listen connection to be removed.
    expect_any(__wrap_amxo_connection_remove, parser);
    expect_value(__wrap_amxo_connection_remove, fd, 99);

    expect_any(__wrap_imtp_connection_delete, icon);

    socket_config_delete(config);
}

void test_socket_enable(UNUSED void** state) {
    amxd_object_t* object = NULL;
    amxc_var_t params;

    amxc_var_init(&params);

    // Expect imtp listen connection to be added at test uri.
    expect_any(__wrap_imtp_connection_listen, icon);
    expect_string(__wrap_imtp_connection_listen, uri, TEST_URI);
    will_return(__wrap_imtp_connection_listen, 99);
    will_return(__wrap_imtp_connection_listen, 0);

    // Expect amxo connection to be added for listen socket.
    expect_any(__wrap_amxo_connection_add, parser);
    expect_value(__wrap_amxo_connection_add, fd, 99);
    expect_string(__wrap_amxo_connection_add, uri, TEST_URI);
    expect_value(__wrap_amxo_connection_add, type, AMXO_CUSTOM);
    expect_any(__wrap_amxo_connection_add, priv);

    // Enable the socket.
    assert_true(socket_config_enable(config));

    // Assert that datamodel parameter connected is not yet set.
    object = amxd_dm_findf(mock_get_dm(), "CommConfig");
    assert_non_null(object);
    assert_int_equal(amxd_object_get_params(object, &params, amxd_dm_access_protected), 0);
    assert_false(GETP_BOOL(&params, "Connected"));

    amxc_var_clean(&params);
}

void test_socket_connect(UNUSED void** state) {
    amxd_object_t* object = NULL;
    amxc_var_t params;

    amxc_var_init(&params);

    // Expect imtp connection to be accepted and amxo connection added.
    expect_any(__wrap_imtp_connection_accept, icon);
    will_return(__wrap_imtp_connection_accept, 50);

    expect_value(__wrap_imtp_connection_get_con, fd, 50);

    expect_any(__wrap_amxo_connection_add, parser);
    expect_value(__wrap_amxo_connection_add, fd, 50);
    expect_value(__wrap_amxo_connection_add, uri, NULL);
    expect_value(__wrap_amxo_connection_add, type, AMXO_CUSTOM);
    expect_any(__wrap_amxo_connection_add, priv);

    // Mock a process connecting to the listen socket.
    socket_accept_cb(99, config);

    // Assert that datamodel parameter connected is set.
    object = amxd_dm_findf(mock_get_dm(), "CommConfig");
    assert_non_null(object);
    assert_int_equal(amxd_object_get_params(object, &params, amxd_dm_access_protected), 0);
    assert_true(GETP_BOOL(&params, "Connected"));

    // Check that a second connect will not trigger anything.
    socket_accept_cb(99, config);

    amxc_var_clean(&params);
}

void test_socket_send(UNUSED void** state) {
    amxc_var_t data;
    packet_id_t packet_id;

    // Mock packet data.
    amxc_var_init(&data);
    amxc_var_set_type(&data, AMXC_VAR_ID_HTABLE);
    amxc_var_add_key(cstring_t, &data, "INFO", "Hello World");

    // Mock packet id.
    packet_id.id = 5;
    packet_id.group = 6;

    // Expect a write to the imtp connection.
    expect_any(__wrap_imtp_connection_write, icon);
    expect_any(__wrap_imtp_connection_write, itlv);
    will_return(__wrap_imtp_connection_write, 0);

    // Send out the mock packet and data.
    assert_true(socket_config_send(config, &packet_id, &data));

    amxc_var_clean(&data);
}

void test_socket_read(UNUSED void** state) {

    // Expect a read from the imtp connection
    expect_any(__wrap_imtp_connection_read, icon);
    expect_any(__wrap_imtp_connection_read, itlv);
    will_return(__wrap_imtp_connection_read, 6);
    will_return(__wrap_imtp_connection_read, 5);
    will_return(__wrap_imtp_connection_read, 1);
    will_return(__wrap_imtp_connection_read, 1);

    // Expect the response cb will be called
    expect_value(socket_config_response_cb, id->id, 5);
    expect_value(socket_config_response_cb, id->group, 6);
    expect_value(socket_config_response_cb, verdict->verdict, 1);
    expect_value(socket_config_response_cb, verdict->mark, 1);
    expect_value(socket_config_response_cb, verdict->mark_mask, 1);
    expect_value(socket_config_response_cb, userdata, userdata);

    // Mock a read from the socket
    socket_read_cb(50, config);
}
