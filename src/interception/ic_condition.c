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

#include <amxc/amxc_macros.h>
#include <debug/sahtrace.h>
#include <fwrules/fw.h>
#include <fwinterface/interface.h>

#include "interception/ic_condition.h"

#define ME "ic_condition"

static amxc_llist_t ic_cond_llist;
static amxc_llist_t bypass_cond_llist;
static bool ic_cond_init = false;
static amxp_timer_t* implement_timer = NULL;

static bool ic_condition_append(ic_condition_t* ic_cond) {
    ic_condition_t* ref = NULL;
    bool ret = false;
    uint32_t qnum_min = packetinterception_get_qnum_min();
    uint32_t qnum_max = packetinterception_get_qnum_max();
    uint32_t qnum_temp = qnum_min;

    when_null(ic_cond, exit);

    // Bypass conditions are added to their own list.
    if(ic_cond->type == BYPASS) {
        ic_cond->qnum = 0;
        amxc_llist_append(&bypass_cond_llist, &ic_cond->it);
        ret = true;
        goto exit;
    }

    // If there are no intercept conditions in the list, append the new condition
    if(amxc_llist_is_empty(&ic_cond_llist)) {
        ic_cond->qnum = qnum_min;
        amxc_llist_append(&ic_cond_llist, &ic_cond->it);
        ret = true;
        goto exit;
    }

    ref = amxc_llist_it_get_data(amxc_llist_get_last(&ic_cond_llist), ic_condition_t, it);
    when_null(ref, exit);

    // Check if limit is reached
    if(ref->qnum == qnum_max) {
        SAH_TRACEZ_ERROR(ME, "NFqueue number limit reached [%d]", qnum_max);
        goto exit;
    }

    // If the last intercept condition's qnum is the expected value, simply append the new one
    if(ref->qnum == qnum_min + amxc_llist_size(&ic_cond_llist) - 1) {
        ic_cond->qnum = ref->qnum + 1;
        amxc_llist_append(&ic_cond_llist, &ic_cond->it);
        ret = true;
        goto exit;
    }

    // Need to find a unused qnum in the list;
    amxc_llist_for_each(it, &ic_cond_llist) {
        ref = amxc_llist_it_get_data(it, ic_condition_t, it);

        if(ref == NULL) {
            continue;
        }

        if(ref->qnum == qnum_temp) {
            qnum_temp++;
        } else {
            //Available qnum found, insert condition in the right place of the list
            ic_cond->qnum = qnum_temp;
            amxc_llist_it_insert_before(&ref->it, &ic_cond->it);
            ret = true;
            break;
        }
    }

exit:
    return ret;
}

ic_condition_t* ic_condition_create(amxd_object_t* object, ic_condition_type_t type) {
    ic_condition_t* ic_cond = NULL;

    when_null(object, exit);

    ic_cond = calloc(1, sizeof(ic_condition_t));
    when_null(ic_cond, exit);

    ic_cond->common.object = object;
    ic_cond->type = type;
    ic_cond->flags = INTERCEPTION_NEW;
    set_status(&ic_cond->common, INTERCEPTION_DISABLED);

    fw_folder_new(&ic_cond->folder);
    fw_folder_new(&ic_cond->folder6);

    amxc_llist_init(&ic_cond->comm_configs);

    //Make sure folder bypass folders are before interception folders
    if(type == BYPASS) {
        fw_folder_set_order(ic_cond->folder, 1);
        fw_folder_set_order(ic_cond->folder6, 1);
    }

    if(!ic_cond_init) {
        amxc_llist_init(&ic_cond_llist);
        ic_cond_init = true;
    }

    if(!ic_condition_append(ic_cond)) {
        SAH_TRACEZ_INFO(ME, "Could not append condition [%s]", OBJECT_NAME(ic_cond->common.object));
        goto cleanup;
    }

    if(type == INTERCEPT) {
        ic_cond->nfqueue = nfqueue_initialize(packetinterception_get_parser(), 0, ic_cond->qnum, true, packet_handler_packet_cb, ic_cond);
        if(!ic_cond->nfqueue) {
            SAH_TRACEZ_INFO(ME, "Could not initialize nfqueue for condition [%s]", OBJECT_NAME(ic_cond->common.object));
            goto cleanup;
        }
    }

    object->priv = ic_cond;

exit:
    return ic_cond;

cleanup:
    set_status(&ic_cond->common, INTERCEPTION_ERROR);
    amxc_llist_it_take(&ic_cond->it);
    nfqueue_cleanup(ic_cond->nfqueue);
    fw_folder_delete(&ic_cond->folder);
    fw_folder_delete(&ic_cond->folder6);

    free(ic_cond);

    return NULL;
}

static void ic_condition_delete(ic_condition_t* ic_cond) {
    SAH_TRACEZ_NOTICE(ME, "Delete Condition [%s]", OBJECT_NAME(ic_cond->common.object));

    amxc_llist_it_take(&ic_cond->it);
    nfqueue_cleanup(ic_cond->nfqueue);
    fw_folder_delete(&ic_cond->folder);
    fw_folder_delete(&ic_cond->folder6);
    fw_commit(fw_rule_callback);
    //Interception Comm configs will be deleted by object destroy handler
    amxc_llist_clean(&ic_cond->comm_configs, NULL);

    free(ic_cond);
}

ic_condition_t* ic_condition_find_by_qnum(uint32_t qnum) {
    ic_condition_t* ic_cond = NULL;

    amxc_llist_for_each(it, &ic_cond_llist) {
        ic_cond = amxc_llist_it_get_data(it, ic_condition_t, it);

        if(ic_cond == NULL) {
            continue;
        }

        if(ic_cond->qnum == qnum) {
            return ic_cond;
        }
    }

    return NULL;
}

static bool ic_condition_implement(ic_condition_t* ic_cond, bool ipv4) {
    fw_rule_t* r = NULL;
    fw_folder_t* folder = NULL;
    const char* table = NULL;
    char* chain = NULL;
    bool res = false;

    when_null(ic_cond, exit);

    folder = ipv4 ? ic_cond->folder : ic_cond->folder6;

    r = fw_folder_fetch_default_rule(folder);
    if(r == NULL) {
        SAH_TRACEZ_ERROR(ME, "Failed to fetch rule");
        goto exit;
    }

    table = packetinterception_get_table("interception", "mangle");
    chain = interception_config_get_chain_name(ic_cond->config, ipv4, false);

    fw_rule_set_table(r, table);
    fw_rule_set_chain(r, chain);
    fw_rule_set_ipv4(r, ipv4);

    if(ic_cond->type == INTERCEPT) {
        fw_rule_set_target_nfqueue_options(r, ic_cond->qnum, 1, 0);
    } else if(ic_cond->type == BYPASS) {
        fw_rule_set_target_return(r);
    }

    fw_folder_push_rule(folder, r);

    if(!condition_implement(ic_cond->condition, folder)) {
        goto exit;
    }

    fw_folder_set_enabled(folder, true);
    res = true;

exit:
    free(chain);
    return res;
}

static bool ic_condition_activate(ic_condition_t* ic_cond) {
    bool res = false;
    bool enabled = amxd_object_get_value(bool, ic_cond->common.object, "Enable", NULL);

    if(enabled && (ic_cond->config->common.status == INTERCEPTION_ENABLED) && packetinterception_get_enable()) {
        if(ic_cond->common.status != INTERCEPTION_ENABLED) {

            if(!ic_cond->condition) {
                SAH_TRACEZ_INFO(ME, "No valid condition specified");
                set_status(&ic_cond->common, INTERCEPTION_ERROR_MISCONFIG);
                goto error;
            }

            if(ic_cond->condition->ipversion != 6) {
                SAH_TRACEZ_INFO(ME, "Apply IPV4 Condition");
                res = ic_condition_implement(ic_cond, 1);
                if(res == false) {
                    set_status(&ic_cond->common, INTERCEPTION_ERROR);
                    goto error;
                }
            }

            if(ic_cond->condition->ipversion != 4) {
                SAH_TRACEZ_INFO(ME, "Apply IPV6 Condition");
                res = ic_condition_implement(ic_cond, 0);
                if(res == false) {
                    set_status(&ic_cond->common, INTERCEPTION_ERROR);
                    goto error;
                }
            }

            if(fw_commit(fw_rule_callback) != 0) {
                SAH_TRACEZ_ERROR(ME, "Failed to commit rules");
                set_status(&ic_cond->common, INTERCEPTION_ERROR);
                goto error;
            }

            set_status(&ic_cond->common, INTERCEPTION_ENABLED);

        } else {
            SAH_TRACEZ_NOTICE(ME, "Condition[%s] is already active", OBJECT_NAME(ic_cond->common.object));
        }
    } else {
        SAH_TRACEZ_INFO(ME, "Condition[%s] is not active", OBJECT_NAME(ic_cond->common.object));
    }

    return true;

error:
    SAH_TRACEZ_INFO(ME, "Clean Firewall rules.");
    fw_folder_delete_rules(ic_cond->folder);
    fw_folder_delete_rules(ic_cond->folder6);
    fw_commit(fw_rule_callback);
    return res;
}

static bool ic_condition_deactivate(ic_condition_t* ic_cond) {
    if(ic_cond->common.status == INTERCEPTION_ENABLED) {
        SAH_TRACEZ_NOTICE(ME, "Condition [%s] Active, deactivate it", OBJECT_NAME(ic_cond->common.object));
        fw_folder_delete_rules(ic_cond->folder);
        fw_folder_delete_rules(ic_cond->folder6);
        fw_commit(fw_rule_callback);
        set_status(&ic_cond->common, INTERCEPTION_DISABLED);
    } else {
        SAH_TRACEZ_INFO(ME, "Condition [%s] already inactive, continue", OBJECT_NAME(ic_cond->common.object));
    }
    return true;
}

void ic_condition_activate_deactivate_all(bool activate) {
    ic_condition_t* ic_cond = NULL;

    amxc_llist_for_each(it, &bypass_cond_llist) {
        ic_cond = amxc_llist_it_get_data(it, ic_condition_t, it);

        if(ic_cond == NULL) {
            continue;
        }

        if(activate) {
            ic_condition_activate(ic_cond);
        } else {
            ic_condition_deactivate(ic_cond);
        }
    }

    amxc_llist_for_each(it, &ic_cond_llist) {
        ic_cond = amxc_llist_it_get_data(it, ic_condition_t, it);

        if(ic_cond == NULL) {
            continue;
        }

        if(activate) {
            ic_condition_activate(ic_cond);
        } else {
            ic_condition_deactivate(ic_cond);
        }
    }
    if(fw_apply() != 0) {
        SAH_TRACEZ_WARNING(ME, "fw_apply failed");
    }
}

static void ic_condition_implement_changes_list(amxc_llist_t* llist) {
    ic_condition_t* ic_cond = NULL;

    amxc_llist_for_each(it, llist) {
        ic_cond = amxc_llist_it_get_data(it, ic_condition_t, it);

        if(ic_cond == NULL) {
            continue;
        }

        if(ic_cond->flags & INTERCEPTION_DELETED) {
            SAH_TRACEZ_INFO(ME, "Delete Condition [%s] for Config [%s]",
                            OBJECT_NAME(ic_cond->common.object), OBJECT_NAME(ic_cond->config->common.object));
            ic_condition_deactivate(ic_cond);
            ic_condition_delete(ic_cond);
        } else if(ic_cond->flags & INTERCEPTION_NEW) {
            SAH_TRACEZ_INFO(ME, "Add new Condition [%s] for Config [%s]",
                            OBJECT_NAME(ic_cond->common.object), OBJECT_NAME(ic_cond->config->common.object));
            ic_condition_activate(ic_cond);
            ic_cond->flags = 0;
        } else if(ic_cond->flags & INTERCEPTION_MODIFIED) {
            SAH_TRACEZ_INFO(ME, "Deactivate, activate Condition [%s] for Config [%s]",
                            OBJECT_NAME(ic_cond->common.object), OBJECT_NAME(ic_cond->config->common.object));
            ic_condition_deactivate(ic_cond);
            ic_condition_activate(ic_cond);
            ic_cond->flags = 0;
        }
    }
}

bool ic_condition_implement_changes(void) {

    ic_condition_implement_changes_list(&ic_cond_llist);
    ic_condition_implement_changes_list(&bypass_cond_llist);

    if(fw_apply() != 0) {
        SAH_TRACEZ_WARNING(ME, "fw_apply failed");
    }
    return true;
}

static void ic_condition_implement_changes_deferred(UNUSED amxp_timer_t* timer, UNUSED void* priv) {
    ic_condition_implement_changes();
}

void ic_condition_implement_changes_defer(void) {
    if(!implement_timer) {
        amxp_timer_new(&implement_timer, ic_condition_implement_changes_deferred, NULL);
    }

    amxp_timer_start(implement_timer, 0);
}

static bool ic_condition_condition_changed_list(condition_t* condition, amxc_llist_t* list, flags_t flag) {
    ic_condition_t* ic_cond = NULL;
    const char* cond_name = NULL;
    const char* cond_name_ic = NULL;
    bool changed = false;


    amxc_llist_for_each(it, list) {
        ic_cond = amxc_llist_it_get_data(it, ic_condition_t, it);

        if(ic_cond == NULL) {
            continue;
        }

        if(flag == INTERCEPTION_NEW) {
            if(ic_cond->condition != NULL) {
                continue;
            }

            cond_name = OBJECT_NAME(condition->object);
            cond_name_ic = OBJECT_NAME(ic_cond->common.object);

            if(cond_name && cond_name_ic && (strcmp(cond_name, cond_name_ic) == 0)) {
                ic_cond->flags = INTERCEPTION_MODIFIED;
                changed = true;
            }
        } else {
            if(ic_cond->condition == condition) {
                if(flag == INTERCEPTION_DELETED) {
                    ic_cond->condition = NULL;
                }
                ic_cond->flags = INTERCEPTION_MODIFIED;
                changed = true;
            }
        }
    }

    return changed;
}

bool ic_condition_condition_changed(condition_t* condition, flags_t flag) {
    bool ret = false;

    when_null(condition, exit);

    ret |= ic_condition_condition_changed_list(condition, &ic_cond_llist, flag);
    ret |= ic_condition_condition_changed_list(condition, &bypass_cond_llist, flag);

    if(ret) {
        ic_condition_implement_changes_defer();
    }

exit:
    return ret;
}

void ic_condition_config_deleted(interception_config_t* config) {
    ic_condition_t* ic_cond = NULL;

    when_null(config, exit);

    amxc_llist_for_each(it, &ic_cond_llist) {
        ic_cond = amxc_llist_it_get_data(it, ic_condition_t, it);

        if(ic_cond == NULL) {
            continue;
        }

        if(ic_cond->config == config) {
            ic_cond->flags = INTERCEPTION_DELETED;
        }
    }

    amxc_llist_for_each(it, &bypass_cond_llist) {
        ic_cond = amxc_llist_it_get_data(it, ic_condition_t, it);

        if(ic_cond == NULL) {
            continue;
        }

        if(ic_cond->config == config) {
            ic_cond->flags = INTERCEPTION_DELETED;
        }
    }

exit:
    return;
}
