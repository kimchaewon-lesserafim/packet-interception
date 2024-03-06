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

#include <fwrules/fw_rule.h>

#include "condition/dm_condition.h"
#include "interception/dm_interception.h"
#include "packet-handler/dm_packet-handler.h"

#include "mock.h"

static amxd_dm_t dm;
static amxo_parser_t parser;
static amxd_object_t* root_obj = NULL;

static const char* odl_defs = "test_packetinterception.odl";

amxo_parser_t* mock_get_parser(void) {
    return &parser;
}

amxd_dm_t* mock_get_dm(void) {
    return &dm;
}

amxd_object_t* mock_get_root_obj(void) {
    return root_obj;
}

void mock_init(void) {
    assert_int_equal(amxd_dm_init(&dm), amxd_status_ok);
    assert_int_equal(amxo_parser_init(&parser), 0);

    root_obj = amxd_dm_get_root(&dm);
    assert_non_null(root_obj);

    // actions
    amxo_resolver_ftab_add(&parser, "ic_instance_cleanup", AMXO_FUNC(_ic_instance_cleanup));
    amxo_resolver_ftab_add(&parser, "ic_cond_instance_cleanup", AMXO_FUNC(_ic_cond_instance_cleanup));
    amxo_resolver_ftab_add(&parser, "ic_comm_config_instance_cleanup", AMXO_FUNC(_ic_comm_config_instance_cleanup));

    amxo_resolver_ftab_add(&parser, "cond_instance_cleanup", AMXO_FUNC(_cond_instance_cleanup));

    assert_int_equal(amxo_resolver_ftab_add(&parser, "handler_instance_cleanup", AMXO_FUNC(_handler_instance_cleanup)), 0);
    assert_int_equal(amxo_resolver_ftab_add(&parser, "handler_stats_read", AMXO_FUNC(_handler_stats_read)), 0);
    assert_int_equal(amxo_resolver_ftab_add(&parser, "handler_stats_list", AMXO_FUNC(_handler_stats_list)), 0);
    assert_int_equal(amxo_resolver_ftab_add(&parser, "handler_stats_describe", AMXO_FUNC(_handler_stats_describe)), 0);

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

    assert_int_equal(amxo_resolver_ftab_add(&parser, "handler_start", AMXO_FUNC(_handler_start)), 0);
    assert_int_equal(amxo_resolver_ftab_add(&parser, "handler_stop", AMXO_FUNC(_handler_stop)), 0);
    assert_int_equal(amxo_resolver_ftab_add(&parser, "handler_added", AMXO_FUNC(_handler_added)), 0);
    assert_int_equal(amxo_resolver_ftab_add(&parser, "handler_changed", AMXO_FUNC(_handler_changed)), 0);

    amxo_resolver_ftab_add(&parser, "packetinterception_start", AMXO_FUNC(_packetinterception_start));
    amxo_resolver_ftab_add(&parser, "packetinterception_enabled_changed", AMXO_FUNC(_packetinterception_enabled_changed));

    //checks
    amxo_resolver_ftab_add(&parser, "cond_check_IP", AMXO_FUNC(_cond_check_IP));
    amxo_resolver_ftab_add(&parser, "cond_list_check_protocol", AMXO_FUNC(_cond_list_check_protocol));
    amxo_resolver_ftab_add(&parser, "cond_list_check_port", AMXO_FUNC(_cond_list_check_port));
    amxo_resolver_ftab_add(&parser, "cond_list_check_connstate", AMXO_FUNC(_cond_list_check_connstate));

    assert_int_equal(amxo_resolver_ftab_add(&parser, "handler_check_mark", AMXO_FUNC(_handler_check_mark)), 0);

    assert_int_equal(amxo_parser_parse_file(&parser, odl_defs, root_obj), 0);
    printf("PARSER MESSAGE = %s\n", amxc_string_get(&parser.msg, 0));

    handle_events();
}

void mock_cleanup(void) {
    amxo_resolver_import_close_all();
    amxo_parser_clean(&parser);
    amxd_dm_clean(&dm);
}

void read_sigalrm(void) {
    sigset_t mask;
    int sfd;
    struct signalfd_siginfo fdsi;
    ssize_t s;

    sigemptyset(&mask);
    sigaddset(&mask, SIGALRM);

    sigprocmask(SIG_BLOCK, &mask, NULL);

    sfd = signalfd(-1, &mask, 0);
    s = read(sfd, &fdsi, sizeof(struct signalfd_siginfo));
    assert_int_equal(s, sizeof(struct signalfd_siginfo));
    if(fdsi.ssi_signo == SIGALRM) {
        printf("Got SIGALRM\n");
    } else {
        printf("Read unexpected signal\n");
    }
}

void handle_events(void) {
    while(amxp_signal_read() == 0) {
    }
}
