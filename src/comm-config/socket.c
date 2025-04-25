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
#include <debug/sahtrace.h>
#include <debug/sahtrace_macros.h>
#include <errno.h>

#include "interception/ic_comm-config.h"
#include "comm-config/socket.h"

#include <imtp/imtp_frame.h>

#include <yajl/yajl_gen.h>
#include <amxj/amxj_variant.h>

#define ME "socket"

static amxc_llist_t socket_configs;
static bool socket_init = false;

static bool socket_dm_set_boolvalue(amxd_object_t* obj, const char* name, bool value) {
    bool ret = false;
    amxd_trans_t trans;
    amxd_status_t trans_ret;
    amxd_dm_t* dm = packetinterception_get_dm();

    when_failed(trans_ret = amxd_trans_init(&trans), end);
    when_failed(trans_ret = amxd_trans_set_attr(&trans, amxd_tattr_change_ro, true), cleanup);
    when_failed(trans_ret = amxd_trans_select_object(&trans, obj), cleanup);
    when_failed(trans_ret = amxd_trans_set_value(bool, &trans, name, value), cleanup);

    when_failed(trans_ret = amxd_trans_apply(&trans, dm), cleanup);

    ret = true;

cleanup:
    amxd_trans_clean(&trans);

end:
    return ret;
}

static bool socket_process_verdict(socket_config_t* config, packet_id_t* id, packet_verdict_t* verdict) {
    ic_condition_t* ic_cond = NULL;
    ic_comm_config_t* ic_comm = NULL;
    bool config_found = false;
    bool ret = false;

    when_null(verdict, exit);
    when_null(config, exit);

    ic_cond = ic_condition_find_by_qnum(id->group);
    when_null_trace(ic_cond, exit, ERROR, "Could not find nfqueue with qnum [%d]", id->group);

    amxc_llist_for_each(it, &ic_cond->comm_configs) {
        ic_comm = amxc_llist_it_get_data(it, ic_comm_config_t, it);
        if(!ic_comm) {
            continue;
        }

        if(ic_comm->comm_config == config) {
            config_found = true;
            break;
        }
    }

    when_false_trace(config_found, exit, INFO,
                     "Communication Config [%s] can not decide for packets of Intercept Condition [%s]",
                     OBJECT_NAME(config->common.object), OBJECT_NAME(ic_cond->common.object));

    ret = packet_handler_verdict_cb(ic_cond->handler, ic_cond->nfqueue, id, verdict, ic_cond->nr_of_packets);

exit:
    return ret;
}

void socket_read_cb(UNUSED int fd, void* data) {
    const char* uri = NULL;
    socket_config_t* socket = (socket_config_t*) data;
    imtp_frame_t* frame = NULL;
    const imtp_tlv_t* id_tlv = NULL;
    const imtp_tlv_t* verdict_tlv = NULL;
    packet_id_t* id = NULL;
    packet_verdict_t* verdict = NULL;
    int ret = 0;
    int res = -1;

    when_null(socket, exit);

    ret = imtp_connection_read_frame(socket->accepted_conn, &frame);
    if(ret < 0) {
        SAH_TRACEZ_ERROR(ME, "Could not read data, closing socket");
        amxo_connection_remove(packetinterception_get_parser(), imtp_connection_get_fd(socket->accepted_conn));
        imtp_connection_delete(&socket->accepted_conn);
        socket_dm_set_boolvalue(socket->common.object, "Connected", false);
        uri = object_da_string(socket->common.object, "URI");
        if(!uri) {
            SAH_TRACEZ_ERROR(ME, "Parameter URI can not be empty");
            set_status(&socket->common, INTERCEPTION_ERROR_MISCONFIG);
            goto exit;
        }
        res = imtp_connection_listen(&socket->listen_conn, uri, NULL);
        if(res != 0) {
            SAH_TRACEZ_ERROR(ME, "Could not create listen socket on URI [%s]", uri);
            set_status(&socket->common, INTERCEPTION_ERROR);
            goto exit;
        }

        res = amxo_connection_add(packetinterception_get_parser(), imtp_connection_get_fd(socket->listen_conn),
                                  socket_accept_cb, uri, AMXO_CUSTOM, socket);
        if(res != 0) {
            SAH_TRACEZ_ERROR(ME, "Could not add parser to URI [%s]", uri);
            imtp_connection_delete(&socket->listen_conn);
            set_status(&socket->common, INTERCEPTION_ERROR);
            goto exit;
        }

        goto exit;
    }

    when_true_trace(ret > 0, exit, INFO, "Not all data was read, more data still coming");
    when_true(socket->event_only, exit);

    id_tlv = imtp_frame_get_first_tlv(frame, imtp_tlv_type_packet_id);
    when_null_trace(id_tlv, exit, ERROR, "Data did not not contain Packet ID");
    id = (packet_id_t*) ((int8_t*) id_tlv->value + id_tlv->offset);

    verdict_tlv = imtp_frame_get_first_tlv(frame, imtp_tlv_type_packet_verdict);
    when_null_trace(id_tlv, exit, ERROR, "Data did not not contain Packet Verdict");
    verdict = (packet_verdict_t*) ((int8_t*) verdict_tlv->value + verdict_tlv->offset);

    when_false_trace(socket_process_verdict(socket, id, verdict), exit, ERROR, "Could not apply verdict to packet");

exit:
    imtp_frame_delete(&frame);
    return;
}

static bool socket_config_send(socket_config_t* socket, nfqueue_data_t* nfqdata) {
    imtp_frame_t* frame = NULL;
    imtp_tlv_t* id = NULL;
    imtp_tlv_t* nl_data = NULL;
    imtp_tlv_t* payload = NULL;
    int retval = -1;
    bool ret = false;

    when_null(socket, exit);
    when_null(nfqdata, exit);
    when_null(socket->accepted_conn, exit);

    retval = imtp_frame_new(&frame);
    when_failed(retval, exit);

    retval = imtp_tlv_new(&id, imtp_tlv_type_packet_id, sizeof(packet_id_t), &nfqdata->id, 0, IMTP_TLV_COPY);
    when_failed(retval, exit);

    retval = imtp_tlv_new(&nl_data, imtp_tlv_type_packet_meta, sizeof(packet_data_t), &nfqdata->packet, 0, IMTP_TLV_COPY);
    when_failed(retval, exit);

    retval = imtp_tlv_new(&payload, imtp_tlv_type_packet_payload, nfqdata->packet.payload_len, nfqdata->packet.payload, 0, IMTP_TLV_COPY);
    when_failed(retval, exit);

    retval = imtp_frame_tlv_add(frame, id);
    when_failed(retval, exit);

    retval = imtp_frame_tlv_add(frame, nl_data);
    when_failed(retval, exit);

    retval = imtp_frame_tlv_add(frame, payload);
    when_failed(retval, exit);

    when_failed_trace(imtp_connection_write_frame(socket->accepted_conn, frame), exit, ERROR, "Cannot write imtp");

    ret = true;

exit:
    imtp_frame_delete(&frame);
    return ret;
}

static bool socket_config_send_packet_judge(ic_condition_t* ic_cond, nfqueue_data_t* nfqdata, uint64_t* priority) {
    ic_comm_config_t* ic_comm = NULL;
    ic_comm_config_t* ic_comm_temp = NULL;
    socket_config_t* config = NULL;
    bool ret = false;

    when_null(ic_cond, exit);
    when_null(nfqdata, exit);
    when_null_trace(priority, exit, ERROR, "priority is NULL");

    amxc_llist_for_each(it, &ic_cond->comm_configs) {
        ic_comm_temp = amxc_llist_it_get_data(it, ic_comm_config_t, it);

        if((!ic_comm || (ic_comm->priority > ic_comm_temp->priority)) && (ic_comm_temp->priority > *priority)) {
            ic_comm = ic_comm_temp;
        }
    }

    when_null(ic_comm, exit);
    config = ic_comm->comm_config;
    when_null_trace(config, exit, ERROR, "Comm config is NULL");
    *priority = ic_comm->priority;

    ret = socket_config_send(config, nfqdata);
    if(config->event_only == true) {
        ret = false;
    }

exit:
    return ret;
}

bool socket_config_send_packet(ic_condition_t* ic_cond, nfqueue_data_t* nfqdata, uint64_t* priority) {
    uint64_t cur_priority = *priority;
    bool ret = false;

    while(socket_config_send_packet_judge(ic_cond, nfqdata, priority) == false) {
        if(cur_priority != *priority) {
            cur_priority = *priority;
        } else {
            goto exit;
        }
    }

    ret = true;

exit:
    return ret;
}

void socket_accept_cb(UNUSED int fd, void* data) {
    socket_config_t* socket = (socket_config_t*) data;
    int fd_new = -1;
    int ret = 0;

    when_null(socket, exit);
    when_null(socket->listen_conn, exit);

    when_not_null_trace(socket->accepted_conn, exit, WARNING, "Socket Communication Config already has accepted a connection");

    fd_new = imtp_connection_accept(socket->listen_conn);
    when_true(fd_new < 0, exit);

    socket->accepted_conn = imtp_connection_get_con(fd_new);
    when_null_trace(socket->accepted_conn, exit, WARNING, "Could not accept connection");

    ret = amxo_connection_add(packetinterception_get_parser(), imtp_connection_get_fd(socket->accepted_conn),
                              socket_read_cb, NULL, AMXO_CUSTOM, socket);
    when_failed_trace(ret, exit, ERROR, "Could not add parser to connection");

    amxd_object_set_bool(socket->common.object, "Connected", true);
    amxo_connection_remove(packetinterception_get_parser(), imtp_connection_get_fd(socket->listen_conn));
    imtp_connection_delete(&socket->listen_conn);

exit:
    return;
}

bool socket_config_activate(socket_config_t* socket) {
    const char* uri = NULL;
    int res = -1;
    bool enabled = false;
    bool ret = false;

    when_null(socket, exit);

    enabled = amxd_object_get_value(bool, socket->common.object, "Enable", NULL);
    socket->event_only = amxd_object_get_value(bool, socket->common.object, "Event", NULL);

    if(enabled && packetinterception_get_enable()) {
        if(socket->common.status != INTERCEPTION_ENABLED) {
            uri = object_da_string(socket->common.object, "URI");
            if(!uri) {
                SAH_TRACEZ_ERROR(ME, "Parameter URI can not be empty");
                set_status(&socket->common, INTERCEPTION_ERROR_MISCONFIG);
                goto exit;
            }

            res = imtp_connection_listen(&socket->listen_conn, uri, NULL);
            if(res != 0) {
                SAH_TRACEZ_ERROR(ME, "Could not create listen socket on URI [%s]", uri);
                set_status(&socket->common, INTERCEPTION_ERROR);
                goto exit;
            }

            res = amxo_connection_add(packetinterception_get_parser(), imtp_connection_get_fd(socket->listen_conn),
                                      socket_accept_cb, uri, AMXO_CUSTOM, socket);
            if(res != 0) {
                SAH_TRACEZ_ERROR(ME, "Could not add parser to URI [%s]", uri);
                imtp_connection_delete(&socket->listen_conn);
                set_status(&socket->common, INTERCEPTION_ERROR);
                goto exit;
            }

            set_status(&socket->common, INTERCEPTION_ENABLED);
        } else {
            SAH_TRACEZ_NOTICE(ME, "Socket [%s] is already active", OBJECT_NAME(socket->common.object));
        }
    } else {
        SAH_TRACEZ_INFO(ME, "Socket [%s] is not active", OBJECT_NAME(socket->common.object));
    }

    ret = true;

exit:
    return ret;
}

bool socket_config_deactivate(socket_config_t* socket) {
    bool ret = false;

    when_null(socket, exit);

    if(socket->common.status == INTERCEPTION_ENABLED) {
        if(socket->accepted_conn) {
            amxo_connection_remove(packetinterception_get_parser(), imtp_connection_get_fd(socket->accepted_conn));
            imtp_connection_delete(&socket->accepted_conn);
        }

        if(socket->listen_conn) {
            amxo_connection_remove(packetinterception_get_parser(), imtp_connection_get_fd(socket->listen_conn));
            imtp_connection_delete(&socket->listen_conn);
        }
        socket_dm_set_boolvalue(socket->common.object, "Connected", false);
        set_status(&socket->common, INTERCEPTION_DISABLED);
    } else {
        SAH_TRACEZ_INFO(ME, "Socket [%s] already inactive, continue", OBJECT_NAME(socket->common.object));
    }

    ret = true;

exit:
    return ret;
}

void socket_config_activate_deactivate_all(bool activate) {
    socket_config_t* socket = NULL;

    amxc_llist_for_each(it, &socket_configs) {
        socket = amxc_llist_it_get_data(it, socket_config_t, it);
        if(activate) {
            socket_config_activate(socket);
        } else {
            socket_config_deactivate(socket);
        }
    }
}

socket_config_t* socket_config_find(const char* name) {
    socket_config_t* socket = NULL;

    amxc_llist_for_each(it, &socket_configs) {
        socket = amxc_llist_it_get_data(it, socket_config_t, it);
        if(strcmp(OBJECT_NAME(socket->common.object), name) == 0) {
            return socket;
        }
    }

    return NULL;
}

socket_config_t* socket_config_create(amxd_object_t* object) {
    socket_config_t* socket = NULL;

    when_null(object, exit);

    socket = calloc(1, sizeof(socket_config_t));
    when_null(socket, exit);

    object->priv = socket;

    socket->common.object = object;
    socket->common.status = INTERCEPTION_DISABLED;

    if(!socket_init) {
        amxc_llist_init(&socket_configs);
        socket_init = true;
    }

    amxc_llist_append(&socket_configs, &socket->it);

exit:
    return socket;
}

void socket_config_delete(socket_config_t* socket) {
    when_null(socket, exit);

    socket_config_deactivate(socket);
    amxc_llist_it_take(&socket->it);
    socket->common.object->priv = NULL;

    if(amxc_llist_is_empty(&socket_configs)) {
        amxc_llist_clean(&socket_configs, NULL);
        socket_init = false;
    }

    free(socket);
    socket = NULL;

exit:
    return;
}