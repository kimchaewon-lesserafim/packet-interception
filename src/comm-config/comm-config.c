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

#include "packet-interception/variant_packet_data.h"

#include "comm-config/comm-config.h"
#include "comm-config/parser.h"
#include "interception/ic_comm-config.h"

#define ME "comm_config"

static amxc_llist_t comm_config_llist;
static bool comm_config_init = false;

static bool comm_config_process_verdict(packet_id_t* packet, packet_verdict_t* verdict, void* userdata) {
    communication_config_t* config = (communication_config_t*) userdata;
    ic_condition_t* ic_cond = NULL;
    ic_comm_config_t* ic_comm = NULL;
    bool config_found = false;
    bool ret = false;

    when_null(packet, exit);
    when_null(verdict, exit);
    when_null(userdata, exit);

    ic_cond = ic_condition_find_by_qnum(packet->group);
    if(!ic_cond) {
        SAH_TRACEZ_ERROR(ME, "Could not find nfqueue with qnum [%d]", packet->group);
        goto exit;
    }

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

    if(!config_found) {
        SAH_TRACEZ_INFO(ME, "Communication Config [%s] can not decide for packets of Intercept Condition [%s]",
                        OBJECT_NAME(config->common.object), OBJECT_NAME(ic_cond->common.object));
        goto exit;
    }

    ret = packet_handler_verdict_cb(ic_cond->handler, ic_cond->nfqueue, packet, verdict, ic_cond->nr_of_packets);

exit:
    return ret;
}

bool comm_config_send_packet(ic_condition_t* ic_cond, packet_id_t* packet, packet_data_t* data) {
    amxc_var_t dest;
    amxc_var_t var_packet_data;
    ic_comm_config_t* ic_comm = NULL;
    amxc_llist_it_t* it1 = NULL;
    communication_config_t* config = NULL;
    const char* parser_temp;
    bool ret = false;

    when_null(ic_cond, exit);
    when_null(data, exit);

    if(amxc_llist_is_empty(&ic_cond->comm_configs)) {
        SAH_TRACEZ_INFO(ME, "No Communication Configs to send data too");
        goto exit;
    }

    amxc_var_init(&var_packet_data);
    amxc_var_set_packet_data_t(&var_packet_data, data);

    //TODO change for sequential handling

    amxc_llist_for_each(it, &ic_cond->comm_configs) {
        ic_comm = amxc_llist_it_get_data(it, ic_comm_config_t, it);
        ic_comm->flag &= ~INTERCEPTION_MARKED;
    }

    amxc_llist_for_each(it, &ic_cond->comm_configs) {
        ic_comm = amxc_llist_it_get_data(it, ic_comm_config_t, it);
        if(!ic_comm || ic_comm->flag & INTERCEPTION_MARKED) {
            continue;
        }

        config = ic_comm->comm_config;
        if(!config || (config->common.status != INTERCEPTION_ENABLED)) {
            continue;
        }

        parser_temp = amxc_string_get(&config->parser, 0);

        amxc_var_init(&dest);
        parser_parse(parser_temp, &dest, &var_packet_data);

        for(it1 = it; it1; it1 = amxc_llist_it_get_next(it1)) {
            ic_comm = amxc_llist_it_get_data(it, ic_comm_config_t, it);
            if(!ic_comm || ic_comm->flag & INTERCEPTION_MARKED) {
                continue;
            }
            config = ic_comm->comm_config;
            if(!config || (config->common.status != INTERCEPTION_ENABLED)) {
                continue;
            }

            if(strcmp(parser_temp, amxc_string_get(&config->parser, 0)) == 0) {
                ic_comm->flag |= INTERCEPTION_MARKED;
                config->ctrl->config_send(config->priv, packet, &dest);
            }
        }

        amxc_var_clean(&dest);
    }

    ret = true;

exit:
    amxc_var_clean(&var_packet_data);
    return ret;
}

bool comm_config_activate(communication_config_t* config) {
    bool res = false;
    bool enabled = false;

    when_null(config, exit);

    enabled = amxd_object_get_value(bool, config->common.object, "Enable", NULL);

    if(enabled && packetinterception_get_enable()) {
        if(config->common.status != INTERCEPTION_ENABLED) {
            if(config->ctrl->config_enable(config->priv)) {
                set_status(&config->common, INTERCEPTION_ENABLED);
            } else {
                set_status(&config->common, INTERCEPTION_ERROR);
            }
        } else {
            SAH_TRACEZ_NOTICE(ME, "Communication Config [%s] is already active", OBJECT_NAME(config->common.object));
        }
    } else {
        SAH_TRACEZ_INFO(ME, "Communication Config [%s] is not active", OBJECT_NAME(config->common.object));
    }

    res = true;

exit:
    return res;
}

bool comm_config_deactivate(communication_config_t* config) {
    when_null(config, exit);

    config->ctrl->config_disable(config->priv);

    if(config->common.status == INTERCEPTION_ENABLED) {
        SAH_TRACEZ_NOTICE(ME, "Communication Config [%s] Active, deactivate it", OBJECT_NAME(config->common.object));
        set_status(&config->common, INTERCEPTION_DISABLED);
    } else {
        SAH_TRACEZ_INFO(ME, "Communication Config [%s] already inactive, continue", OBJECT_NAME(config->common.object));
    }
exit:
    return true;
}

void comm_config_activate_deactivate_all(bool activate) {
    communication_config_t* config = NULL;

    amxc_llist_for_each(it, &comm_config_llist) {
        config = amxc_llist_it_get_data(it, communication_config_t, it);
        if(!config) {
            continue;
        }

        if(activate) {
            comm_config_activate(config);
        } else {
            comm_config_deactivate(config);
        }
    }
}

communication_config_t* comm_config_find(const char* name) {
    communication_config_t* config = NULL;

    when_null(name, exit);

    amxc_llist_for_each(it, &comm_config_llist) {
        config = amxc_llist_it_get_data(it, communication_config_t, it);
        if(config && (strcmp(name, OBJECT_NAME(config->common.object)) == 0)) {
            return config;
        }
    }

exit:
    return NULL;
}

communication_config_t* comm_config_create(amxd_object_t* object) {
    communication_config_t* config = NULL;
    const char* ctrl = NULL;

    when_null(object, exit);

    config = calloc(1, sizeof(communication_config_t));
    when_null(config, exit);

    if(!comm_config_init) {
        amxc_llist_init(&comm_config_llist);
        comm_config_init = true;
    }

    config->common.object = object;

    ctrl = object_da_string(object, "Controller");
    config->ctrl = comm_config_ctrl_find(ctrl);
    if(!config->ctrl) {
        SAH_TRACEZ_INFO(ME, "Could not find controller [%s]", ctrl);
        free(config);
        config = NULL;
        goto exit;
    }

    config->priv = config->ctrl->config_create(object, packetinterception_get_parser(), comm_config_process_verdict, config);
    if(!config->priv) {
        SAH_TRACEZ_INFO(ME, "Could not create private data for controller [%s]", ctrl);
        free(config);
        config = NULL;
        goto exit;
    }

    amxc_string_init(&config->parser, 32);

    set_status(&config->common, INTERCEPTION_DISABLED);

    amxc_llist_append(&comm_config_llist, &config->it);

    object->priv = config;

exit:
    return config;
}

void comm_config_delete(communication_config_t* config) {
    SAH_TRACEZ_NOTICE(ME, "Delete Communication Config [%s]", OBJECT_NAME(config->common.object));

    config->ctrl->config_delete(config->priv);

    amxc_string_clean(&config->parser);
    amxc_llist_it_take(&config->it);

    config->common.object->priv = NULL;

    free(config);
    config = NULL;
}
