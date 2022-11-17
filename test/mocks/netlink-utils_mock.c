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

#include "netlink-utils_mock.h"
#include <arpa/inet.h>

bool __wrap_nfqueue_judge_packet(nfqueue_t* nfqueue, uint32_t pkt_id, uint32_t pkt_verdict, bool mark, uint32_t pkt_mark) {
    check_expected(nfqueue);
    check_expected(pkt_id);
    check_expected(pkt_verdict);
    check_expected(mark);
    check_expected(pkt_mark);

    assert_non_null(nfqueue);

    return true;
}

bool __wrap_nfqueue_judge_packet_connmark(nfqueue_t* nfqueue, uint32_t pkt_id, uint32_t pkt_verdict, uint32_t pkt_mark, uint32_t pkt_connmark) {
    check_expected(nfqueue);
    check_expected(pkt_id);
    check_expected(pkt_verdict);
    check_expected(pkt_mark);
    check_expected(pkt_connmark);

    assert_non_null(nfqueue);

    return true;
}

nfqueue_t* __wrap_nfqueue_initialize(amxo_parser_t* parser, int8_t ip_version, int32_t group, UNUSED nfqueue_cb cb, void* priv) {
    nfqueue_t* nfqueue = calloc(1, sizeof(int));

    check_expected(parser);
    check_expected(group);
    check_expected(ip_version);
    check_expected(priv);

    assert_non_null(parser);
    assert_non_null(priv);

    return nfqueue;
}

void __wrap_nfqueue_cleanup(nfqueue_t* nfqueue) {
    check_expected(nfqueue);

    free(nfqueue);
}

bool __wrap_conntrack_get_connection_info(conntrack_t* conntrack, conntrack_data_t* data) {
    assert_non_null(conntrack);
    assert_non_null(data);
    data->packets_orig = 0;
    data->packets_repl = 0;

    return true;
}

conntrack_t* __wrap_conntrack_initialize(amxo_parser_t* parser, UNUSED int group) {
    conntrack_t* conntrack = calloc(1, sizeof(int));

    assert_non_null(parser);

    return conntrack;
}

void __wrap_conntrack_cleanup(conntrack_t* conntrack) {
    assert_non_null(conntrack);

    free(conntrack);
}
