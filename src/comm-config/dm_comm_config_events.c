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
#include <string.h>

#include <debug/sahtrace.h>

#include "comm-config/comm-config.h"
#include "comm-config/dm_comm_config.h"
#include "comm-config/parser.h"

#include "amxm/amxm.h"

#define ME "comm_config"

amxd_object_t* comm_config_template(amxd_dm_t* dm) {
    amxd_object_t* templ = NULL;
    templ = amxd_dm_findf(dm, "PacketInterception.CommunicationConfig");
    return templ;
}

static int comm_config_init(UNUSED amxd_object_t* templ, amxd_object_t* instance, UNUSED void* priv) {
    communication_config_t* config = NULL;
    const char* parser = NULL;
    const char* ctrl = NULL;

    when_null(instance, exit);

    ctrl = object_da_string(instance, "Controller");
    amxd_object_add_mib(instance, ctrl);

    config = (communication_config_t*) instance->priv;
    if(config == NULL) {
        config = comm_config_create(instance);
        when_null(config, exit);
    }

    parser = object_da_string(instance, "Parser");
    if(!STRING_EMPTY(parser)) {
        amxc_string_set(&config->parser, object_da_string(instance, "Parser"));
    }

    comm_config_activate(config);

exit:
    return 1;
}

int comm_config_cleanup(UNUSED amxd_object_t* templ, amxd_object_t* instance, UNUSED void* priv) {
    communication_config_t* config = NULL;

    when_null(instance, exit);

    config = (communication_config_t*) instance->priv;
    when_null(config, exit);

    comm_config_delete(config);

exit:
    return 1;
}

void _comm_config_added(UNUSED const char* const sig_name, const amxc_var_t* const event_data, UNUSED void* const priv) {
    amxd_dm_t* dm = packetinterception_get_dm();
    amxd_object_t* comm_configs = amxd_dm_signal_get_object(dm, event_data);
    amxd_object_t* comm_config = amxd_object_get_instance(comm_configs, NULL, GET_UINT32(event_data, "index"));

    SAH_TRACEZ_INFO(ME, "Received event: [%s]", sig_name);

    when_null(comm_config, exit);

    comm_config_init(comm_configs, comm_config, NULL);

exit:
    return;
}

void _comm_config_changed(UNUSED const char* const sig_name,
                          const amxc_var_t* const event_data,
                          UNUSED void* const priv) {
    amxd_dm_t* dm = packetinterception_get_dm();
    amxd_object_t* objCommConfig = amxd_dm_signal_get_object(dm, event_data);
    communication_config_t* config = NULL;
    amxc_var_t* params = GET_ARG(event_data, "parameters");
    amxc_var_t* status_var = GET_ARG(params, "Status");
    const amxc_htable_t* hparams = amxc_var_constcast(amxc_htable_t, params);
    const char* param = NULL;

    // Status update should not trigger interception_config_implement_changes
    amxc_var_take_it(status_var);
    if(amxc_htable_is_empty(hparams)) {
        goto exit;
    }

    SAH_TRACEZ_INFO(ME, "Received event: [%s]", sig_name);

    when_null(objCommConfig, exit);
    config = (communication_config_t*) objCommConfig->priv;
    when_null(config, exit);

    param = GETP_CHAR(params, "Parser.to");
    if(param != NULL) {
        if(STRING_EMPTY(param)) {
            amxc_string_reset(&config->parser);
        } else {
            amxc_string_set(&config->parser, param);
        }
    }

    // Parser update should not trigger deactivation of comm config
    amxc_var_take_it(GET_ARG(params, "Parser"));
    if(amxc_htable_is_empty(hparams)) {
        goto exit;
    }

    comm_config_deactivate(config);
    comm_config_activate(config);

exit:
    return;
}

static void comm_config_load_controllers(void) {
    amxd_dm_t* dm = packetinterception_get_dm();
    amxd_object_t* comm_config = amxd_dm_findf(dm, "PacketInterception");
    const amxc_var_t* comm_config_types = amxd_object_get_param_value(comm_config, "SupportedCommControllers");
    amxc_var_t lconfigs;
    amxm_shared_object_t* so = NULL;
    amxc_string_t mod_path;
    int retval;

    amxc_var_init(&lconfigs);
    amxc_string_init(&mod_path, 0);

    amxc_var_convert(&lconfigs, comm_config_types, AMXC_VAR_ID_LIST);
    amxc_var_for_each(config, &lconfigs) {
        const char* name = GETP_CHAR(config, NULL);
        amxc_string_setf(&mod_path, "%s/mod-comm-ctrl-%s.so",
                         packetinterception_get_comm_config_module_dir("/usr/lib/amx/packet-interception/modules/comm-controller"), name);
        SAH_TRACEZ_INFO(ME, "loading Comm Config Controller [%s] (file = [%s])", name, amxc_string_get(&mod_path, 0));
        retval = amxm_so_open(&so, name, amxc_string_get(&mod_path, 0));
        SAH_TRACEZ_INFO(ME, "Loading Comm Config Controller [%s] returned [%d]", name, retval);
        when_false(retval == 0, exit);
    }

exit:
    amxc_string_clean(&mod_path);
    amxc_var_clean(&lconfigs);
}

void _comm_config_start(UNUSED const char* const sig_name,
                        UNUSED const amxc_var_t* const event_data,
                        UNUSED void* const priv) {

    SAH_TRACEZ_INFO(ME, "Received event: [%s]", sig_name);

    parser_init();
    comm_config_load_controllers();

}

void _comm_config_stop(UNUSED const char* const sig_name,
                       UNUSED const amxc_var_t* const event_data,
                       UNUSED void* const priv) {
    amxd_dm_t* dm = packetinterception_get_dm();
    amxd_object_t* configs = comm_config_template(dm);

    SAH_TRACEZ_INFO(ME, "Received event: [%s]", sig_name);

    when_null(configs, exit);

    amxd_object_for_all(configs, "*", comm_config_cleanup, NULL);

exit:
    return;
}
