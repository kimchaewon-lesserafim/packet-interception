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

#include <imtp/imtp_message.h>

#include "mod-comm-ctrl-socket.h"

#include <amxo/amxo.h>
#include <yajl/yajl_gen.h>
#include <amxj/amxj_variant.h>
#include <amxm/amxm.h>

#define ME "socket"

static const char* object_da_string(amxd_object_t* const object, const char* const name) {
    const char* res = NULL;
    const amxc_var_t* var = NULL;

    when_null(object, out);
    when_str_empty(name, out);

    var = amxd_object_get_param_value(object, name);
    if(var != NULL) {
        res = amxc_var_constcast(cstring_t, var);
    }
out:
    return res;
}

void socket_read_cb(UNUSED int fd, void* data) {
    socket_config_t* socket = (socket_config_t*) data;
    imtp_tlv_t* head = NULL;
    const imtp_tlv_t* packet_tlv = NULL;
    const imtp_tlv_t* verdict_tlv = NULL;
    packet_id_t packet;
    packet_verdict_t verdict;
    int ret = 0;

    when_null(socket, exit);

    ret = imtp_connection_read(socket->accepted_conn, &head);
    if(ret < 0) {
        SAH_TRACEZ_ERROR(ME, "Could not read data, closing socket");
        amxo_connection_remove(socket->parser, imtp_connection_get_fd(socket->accepted_conn));
        imtp_connection_delete(&socket->accepted_conn);
        amxd_object_set_bool(socket->object, "Connected", false);
        goto exit;
    }

    if(ret > 0) {
        SAH_TRACEZ_INFO(ME, "Not all data was read, more data still coming");
        goto exit;
    }

    packet_tlv = imtp_message_get_first_tlv(head, imtp_tlv_type_packet_id);
    if(!packet_tlv) {
        SAH_TRACEZ_ERROR(ME, "Data did not not contain Packet");
        goto exit;
    }

    memcpy(&packet, (uint8_t*) packet_tlv->value + packet_tlv->offset, packet_tlv->length);

    verdict_tlv = imtp_message_get_first_tlv(head, imtp_tlv_type_packet_verdict);
    if(!verdict_tlv) {
        SAH_TRACEZ_ERROR(ME, "Data did not not contain Packet Verdict");
        goto exit;
    }

    memcpy(&verdict, (uint8_t*) verdict_tlv->value + verdict_tlv->offset, verdict_tlv->length);

    if(!socket->cb(&packet, &verdict, socket->userdata)) {
        SAH_TRACEZ_ERROR(ME, "Could not apply verdict to packet");
    }

exit:
    imtp_tlv_delete(&head);
    return;
}

static bool socket_config_add_packetdata_msg(imtp_tlv_t* itlv, packet_data_t* data) {
    imtp_tlv_t* nl_data = NULL;
    imtp_tlv_t* payload = NULL;
    int retval = -1;
    bool ret = false;

    retval = imtp_tlv_new(&nl_data, imtp_tlv_type_packet_meta, sizeof(packet_data_t), data, 0, IMTP_TLV_COPY);
    when_failed(retval, exit);

    retval = imtp_tlv_new(&payload, imtp_tlv_type_packet_payload, data->payload_len, data->payload, 0, IMTP_TLV_COPY);
    when_failed(retval, exit);

    retval = imtp_tlv_add(itlv, nl_data);
    when_failed(retval, exit);

    retval = imtp_tlv_add(itlv, payload);
    when_failed(retval, exit);

    ret = true;

exit:
    if(!ret) {
        imtp_tlv_delete(&nl_data);
        imtp_tlv_delete(&payload);
    }
    return ret;
}

static bool socket_config_add_JSON_msg(imtp_tlv_t* itlv, amxc_var_t* data) {
    amxc_var_t json_var;
    imtp_tlv_t* json_tlv = NULL;
    const char* json = NULL;
    bool ret = false;
    int retval = -1;

    amxc_var_init(&json_var);

    retval = amxc_var_convert(&json_var, data, AMXC_VAR_ID_JSON);
    when_failed(retval, exit);

    json = amxc_var_get_const_jstring_t(&json_var);

    retval = imtp_tlv_new(&json_tlv, imtp_tlv_type_json, strlen(json), (void* ) json, 0, IMTP_TLV_COPY);
    when_failed(retval, exit);

    retval = imtp_tlv_add(itlv, json_tlv);
    when_failed(retval, exit);

    ret = true;

exit:
    if(!ret) {
        imtp_tlv_delete(&json_tlv);
    }
    amxc_var_clean(&json_var);
    return ret;
}

static bool socket_config_create_message(imtp_tlv_t** itlv, packet_id_t* packet) {
    imtp_tlv_t* head = NULL;
    imtp_tlv_t* packet_tlv = NULL;
    int retval = -1;
    bool ret = false;

    retval = imtp_tlv_new(&head, imtp_tlv_type_head, 0, NULL, 0, IMTP_TLV_TAKE);
    when_failed(retval, exit);

    retval = imtp_tlv_new(&packet_tlv, imtp_tlv_type_packet_id, sizeof(packet_id_t), packet, 0, IMTP_TLV_COPY);
    when_failed(retval, exit);

    retval = imtp_tlv_add(head, packet_tlv);
    when_failed(retval, exit);

    *itlv = head;

    ret = true;

exit:
    if(!ret) {
        imtp_tlv_delete(&head);
        imtp_tlv_delete(&packet_tlv);
    }
    return ret;
}

bool socket_config_send(void* priv, packet_id_t* packet, amxc_var_t* data) {
    socket_config_t* socket = (socket_config_t*) priv;
    imtp_tlv_t* itlv = NULL;
    bool ret = false;

    when_null(socket, exit);
    when_null(data, exit);

    if(!socket->accepted_conn) {
        goto exit;
    }

    ret = socket_config_create_message(&itlv, packet);
    when_false(ret, exit);

    if(amxc_var_type_of(data) == AMXC_VAR_ID_PACKET_DATA) {
        ret = socket_config_add_packetdata_msg(itlv, data->data.data);
    } else {
        ret = socket_config_add_JSON_msg(itlv, data);
    }

    when_false(ret, exit);

    imtp_connection_write(socket->accepted_conn, itlv);

    ret = true;

exit:
    imtp_tlv_delete(&itlv);
    return ret;
}

void socket_accept_cb(UNUSED int fd, void* data) {
    socket_config_t* socket = (socket_config_t*) data;
    int fd_new = -1;
    int ret = 0;

    when_null(socket, exit);
    when_null(socket->listen_conn, exit);

    if(socket->accepted_conn) {
        SAH_TRACEZ_WARNING(ME, "Socket Communication Config already has accepted a connection");
        goto exit;
    }

    fd_new = imtp_connection_accept(socket->listen_conn);
    if(fd_new < 0) {
        goto exit;
    }

    socket->accepted_conn = imtp_connection_get_con(fd_new);
    if(!socket->accepted_conn) {
        SAH_TRACEZ_ERROR(ME, "Could not accept connection");
        goto exit;
    }

    ret = amxo_connection_add(socket->parser, imtp_connection_get_fd(socket->accepted_conn),
                              socket_read_cb, NULL, AMXO_CUSTOM, socket);

    if(ret != 0) {
        SAH_TRACEZ_ERROR(ME, "Could not add parser to connection");
        imtp_connection_delete(&socket->accepted_conn);
        goto exit;
    }

    amxd_object_set_bool(socket->object, "Connected", true);

exit:
    return;
}

bool socket_config_enable(void* priv) {
    socket_config_t* socket = (socket_config_t*) priv;
    const char* uri = NULL;
    int res = -1;
    bool ret = false;

    when_null(socket, exit);

    uri = object_da_string(socket->object, "URI");
    if(!uri) {
        goto exit;
    }

    res = imtp_connection_listen(&socket->listen_conn, uri, NULL);
    if(res != 0) {
        SAH_TRACEZ_ERROR(ME, "Could not create listen socket on URI [%s]", uri);
        goto exit;
    }

    res = amxo_connection_add(socket->parser, imtp_connection_get_fd(socket->listen_conn),
                              socket_accept_cb, uri, AMXO_CUSTOM, socket);
    if(res != 0) {
        SAH_TRACEZ_ERROR(ME, "Could not add parser to URI [%s]", uri);
        imtp_connection_delete(&socket->listen_conn);
        goto exit;
    }

    ret = true;

exit:
    return ret;
}

bool socket_config_disable(void* priv) {
    socket_config_t* socket = (socket_config_t*) priv;
    bool ret = false;

    when_null(socket, exit);

    if(socket->accepted_conn) {
        amxo_connection_remove(socket->parser, imtp_connection_get_fd(socket->accepted_conn));
        imtp_connection_delete(&socket->accepted_conn);
    }

    if(socket->listen_conn) {
        amxo_connection_remove(socket->parser, imtp_connection_get_fd(socket->listen_conn));
        imtp_connection_delete(&socket->listen_conn);
    }

    amxd_object_set_bool(socket->object, "Connected", false);

    ret = true;

exit:
    return ret;
}

void* socket_config_create(amxd_object_t* object, amxo_parser_t* parser, config_response_cb cb, void* userdata) {
    socket_config_t* socket = NULL;

    when_null(object, exit);

    socket = calloc(1, sizeof(socket_config_t));
    when_null(socket, exit);

    socket->object = object;
    socket->cb = cb;
    socket->userdata = userdata;
    socket->parser = parser;

exit:
    return socket;
}

void socket_config_delete(void* priv) {
    socket_config_t* socket = (socket_config_t*) priv;

    when_null(socket, exit);

    socket_config_disable(socket);
    free(socket);
    socket = NULL;

exit:
    return;
}

static comm_config_controller_t socket_ctrl = {
    .name = "socket",
    .config_create = socket_config_create,
    .config_delete = socket_config_delete,
    .config_enable = socket_config_enable,
    .config_disable = socket_config_disable,
    .config_send = socket_config_send
};

static AMXM_CONSTRUCTOR socket_config_start(void) {
    SAH_TRACEZ_INFO(ME, "Registering socket Controller");
    comm_config_ctrl_register(&socket_ctrl);

    return 0;
}

static AMXM_DESTRUCTOR socket_config_stop(void) {
    SAH_TRACEZ_INFO(ME, "Deregistering socket Controller");
    comm_config_ctrl_deregister(&socket_ctrl);

    return 0;
}
