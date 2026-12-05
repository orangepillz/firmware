/* Opt-in PUBLIC test-fixture probe, not a wallet or signer.
 * All inputs are compiled-in public data. Never accepts secrets from callers.
 */
#include "py/obj.h"
#include "py/runtime.h"
#include "predicate.h"
#include "public_fixture.h"

static prototype state;
static bool ready;

static mp_obj_t probe_init(void) {
    ready = false;
    if (prototype_init(&state, fixture_prefix0, sizeof(fixture_prefix0),
                       fixture_prefix1, sizeof(fixture_prefix1), fixture_public_scalars,
                       FIXTURE_POOL_SIZE, FIXTURE_D) != 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("invalid public fixture"));
    }
    ready = true;
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_0(probe_init_obj, probe_init);

static mp_obj_t probe_step(mp_obj_t count_obj) {
    mp_int_t count = mp_obj_get_int(count_obj);
    if (!ready || count < 0 || count > PQSB_BATCH_MAX) {
        mp_raise_ValueError(MP_ERROR_TEXT("init first; count must be 0..64"));
    }
    if (prototype_step(&state, (unsigned)count) < 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("invalid probe state"));
    }
    mp_obj_t result[2] = {mp_obj_new_int_from_uint(state.cursor), mp_obj_new_int_from_ull(state.hits)};
    return mp_obj_new_tuple(2, result);
}
static MP_DEFINE_CONST_FUN_OBJ_1(probe_step_obj, probe_step);

static mp_obj_t probe_clear(void) {
    prototype_clear(&state);
    ready = false;
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_0(probe_clear_obj, probe_clear);

static mp_obj_t probe_info(void) {
    mp_obj_t result[5] = {MP_OBJ_NEW_QSTR(MP_QSTR_PUBLIC_TEST_ONLY),
                         mp_obj_new_int_from_uint(sizeof(state)), MP_OBJ_NEW_SMALL_INT(PQSB_BATCH_MAX),
                         MP_OBJ_NEW_SMALL_INT(FIXTURE_POOL_SIZE), MP_OBJ_NEW_SMALL_INT(FIXTURE_D)};
    return mp_obj_new_tuple(5, result);
}
static MP_DEFINE_CONST_FUN_OBJ_0(probe_info_obj, probe_info);

static const mp_rom_map_elem_t probe_globals_table[] = {
    {MP_ROM_QSTR(MP_QSTR___name__), MP_ROM_QSTR(MP_QSTR__pqsb_probe)},
    {MP_ROM_QSTR(MP_QSTR_init), MP_ROM_PTR(&probe_init_obj)},
    {MP_ROM_QSTR(MP_QSTR_step), MP_ROM_PTR(&probe_step_obj)},
    {MP_ROM_QSTR(MP_QSTR_clear), MP_ROM_PTR(&probe_clear_obj)},
    {MP_ROM_QSTR(MP_QSTR_info), MP_ROM_PTR(&probe_info_obj)},
};
static MP_DEFINE_CONST_DICT(probe_globals, probe_globals_table);
const mp_obj_module_t pqsb_probe_module = {
    .base = {&mp_type_module},
    .globals = (mp_obj_dict_t *)&probe_globals,
};
MP_REGISTER_MODULE(MP_QSTR__pqsb_probe, pqsb_probe_module, 1);
