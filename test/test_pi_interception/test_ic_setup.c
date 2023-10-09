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

#include "interception/dm_interception.h"
#include "condition/dm_condition.h"

#include <amxd/amxd_object_expression.h>

#include "mock.h"
#include "fwinterface_mock.h"
#include "test_ic_setup.h"

static amxo_parser_t parser;
static const char* odl_defs = "test_pi_interception.odl";
static fw_rule_t* intercept = NULL;
static fw_rule_t* intercept6 = NULL;
static fw_rule_t* ic_cond = NULL;
static fw_rule_t* ic_cond_bypass = NULL;
static fw_rule_t** rules[] = { &intercept, &intercept6, &ic_cond, &ic_cond_bypass };
static int num_of_rules = 0;

void handle_events(void) {
    while(amxp_signal_read() == 0) {
    }
}

static void setup_test_rules(void) {
    fw_rule_t** r = NULL;
    num_of_rules = sizeof(rules) / sizeof(rules[0]);

    r = rules[0];
    assert_int_equal(mock_fw_rule_new(r), 0);
    assert_int_equal(fw_rule_set_table(*r, packetinterception_get_table("interception", "mangle")), 0);
    assert_int_equal(fw_rule_set_chain(*r, packetinterception_get_chain("FORWARD", "FORWARD_INTERCEPT")), 0);
    assert_int_equal(fw_rule_set_ipv6(*r, false), 0);
    assert_int_equal(fw_rule_set_enabled(*r, true), 0);
    assert_int_equal(fw_rule_set_target_chain(*r, TEST_CHAIN_NAME), 0);

    r = rules[1];
    assert_int_equal(mock_fw_rule_new(r), 0);
    assert_int_equal(fw_rule_set_table(*r, packetinterception_get_table("interception", "mangle")), 0);
    assert_int_equal(fw_rule_set_chain(*r, packetinterception_get_chain("FORWARD6", "FORWARD6_INTERCEPT")), 0);
    assert_int_equal(fw_rule_set_ipv6(*r, true), 0);
    assert_int_equal(fw_rule_set_enabled(*r, true), 0);
    assert_int_equal(fw_rule_set_target_chain(*r, TEST_CHAIN6_NAME), 0);

    r = rules[2];
    assert_int_equal(mock_fw_rule_new(r), 0);
    assert_int_equal(fw_rule_set_table(*r, packetinterception_get_table("interception", "mangle")), 0);
    assert_int_equal(fw_rule_set_chain(*r, TEST_CHAIN_NAME), 0);
    assert_int_equal(fw_rule_set_ipv6(*r, false), 0);
    assert_int_equal(fw_rule_set_enabled(*r, true), 0);
    assert_int_equal(fw_rule_set_protocol(*r, 17), 0);
    assert_int_equal(fw_rule_set_destination_port(*r, 53), 0);
    assert_int_equal(fw_rule_set_source(*r, "192.168.1.1"), 0);
    assert_int_equal(fw_rule_set_conntrack_state(*r, "NEW"), 0);
    assert_int_equal(fw_rule_set_target_nfqueue_options(*r, packetinterception_get_qnum_min(), 1, 0), 0);

    r = rules[3];
    assert_int_equal(mock_fw_rule_new(r), 0);
    assert_int_equal(fw_rule_set_table(*r, packetinterception_get_table("interception", "mangle")), 0);
    assert_int_equal(fw_rule_set_chain(*r, TEST_CHAIN6_NAME), 0);
    assert_int_equal(fw_rule_set_ipv6(*r, true), 0);
    assert_int_equal(fw_rule_set_enabled(*r, true), 0);
    assert_int_equal(fw_rule_set_protocol(*r, 6), 0);
    assert_int_equal(fw_rule_set_destination_port(*r, 34), 0);
    assert_int_equal(fw_rule_set_conntrack_state(*r, "INVALID"), 0);
    assert_int_equal(fw_rule_set_target_return(*r), 0);
}

static void teardown_test_rules(void) {
    int i = 0;
    for(i = 0; i < num_of_rules; i++) {
        assert_int_equal(fw_rule_delete(rules[i]), 0);
    }
}

fw_rule_t* setup_get_rule(int index) {
    return *rules[index];
}

int test_ic_setup(UNUSED void** state) {
    amxd_object_t* root_obj = NULL;
    amxd_dm_t* dm = mock_init_dm();
    int retval = 0;

    assert_int_equal(amxo_parser_init(&parser), 0);
    root_obj = amxd_dm_get_root(dm);
    assert_non_null(root_obj);

    // actions
    amxo_resolver_ftab_add(&parser, "ic_instance_cleanup", AMXO_FUNC(_ic_instance_cleanup));
    amxo_resolver_ftab_add(&parser, "ic_cond_instance_cleanup", AMXO_FUNC(_ic_cond_instance_cleanup));
    amxo_resolver_ftab_add(&parser, "ic_comm_config_instance_cleanup", AMXO_FUNC(_ic_comm_config_instance_cleanup));

    amxo_resolver_ftab_add(&parser, "cond_instance_cleanup", AMXO_FUNC(_cond_instance_cleanup));

    //events
    amxo_resolver_ftab_add(&parser, "ic_start", AMXO_FUNC(_ic_start));
    amxo_resolver_ftab_add(&parser, "ic_stop", AMXO_FUNC(_ic_stop));
    amxo_resolver_ftab_add(&parser, "ic_added", AMXO_FUNC(_ic_added));
    amxo_resolver_ftab_add(&parser, "ic_changed", AMXO_FUNC(_ic_changed));
    amxo_resolver_ftab_add(&parser, "ic_cond_added", AMXO_FUNC(_ic_cond_added));
    amxo_resolver_ftab_add(&parser, "ic_cond_changed", AMXO_FUNC(_ic_cond_changed));
    amxo_resolver_ftab_add(&parser, "ic_comm_config_added", AMXO_FUNC(_ic_comm_config_added));
    amxo_resolver_ftab_add(&parser, "ic_comm_config_changed", AMXO_FUNC(_ic_comm_config_changed));

    amxo_resolver_ftab_add(&parser, "cond_start", AMXO_FUNC(_cond_start));
    amxo_resolver_ftab_add(&parser, "cond_stop", AMXO_FUNC(_cond_stop));
    amxo_resolver_ftab_add(&parser, "cond_added", AMXO_FUNC(_cond_added));
    amxo_resolver_ftab_add(&parser, "cond_changed", AMXO_FUNC(_cond_changed));

    amxo_resolver_ftab_add(&parser, "packetinterception_start", AMXO_FUNC(_packetinterception_start));
    amxo_resolver_ftab_add(&parser, "packetinterception_enabled_changed", AMXO_FUNC(_packetinterception_enabled_changed));

    //checks
    amxo_resolver_ftab_add(&parser, "cond_check_IP", AMXO_FUNC(_cond_check_IP));
    amxo_resolver_ftab_add(&parser, "cond_list_check_protocol", AMXO_FUNC(_cond_list_check_protocol));
    amxo_resolver_ftab_add(&parser, "cond_list_check_port", AMXO_FUNC(_cond_list_check_port));
    amxo_resolver_ftab_add(&parser, "cond_list_check_connstate", AMXO_FUNC(_cond_list_check_connstate));

    retval = amxo_parser_parse_file(&parser, odl_defs, root_obj);
    printf("PARSER MESSAGE = %s\n", amxc_string_get(&parser.msg, 0));
    assert_int_equal(retval, 0);

    handle_events();

    assert_int_equal(_packetinterception_main(0, dm, &parser), 0);
    amxp_sigmngr_emit_signal(&dm->sigmngr, "app:start", NULL);

    handle_events();

    amxo_parser_parse_string(&parser, "include 'test_pi_interception_defaults.odl';", root_obj);
    handle_events();

    setup_test_rules();

    return 0;
}

int test_ic_teardown(UNUSED void** state) {
    amxd_dm_t* dm = mock_get_dm();

    amxp_sigmngr_emit_signal(&dm->sigmngr, "app:stop", NULL);

    handle_events();

    assert_int_equal(_packetinterception_main(1, dm, &parser), 0);

    teardown_test_rules();

    amxo_parser_clean(&parser);
    mock_cleanup_dm();

    return 0;
}