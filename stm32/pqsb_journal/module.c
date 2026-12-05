/* Q-only raw journal transport. Authentication and epoch selection live above it.
 * This module does not establish reboot availability after torn flash ECC writes.
 * No filesystem/block-cache operations are used for journal verification.
 */
#include <stdint.h>
#include <string.h>
#include "py/runtime.h"
#include "py/objstr.h"
#include "py/mperrno.h"
#include "py/mphal.h"
#include "irq.h"
#include "flash.h"
#include "bounds.h"
#include "compact.h"

#if !defined(PQSB_JOURNAL_Q_ONLY) || !defined(STM32L4S5xx)
#error "PQSB journal requires the Q-specific linker reservation"
#endif

#define JOURNAL_START (0x08160000u)
#define JOURNAL_END (0x08180000u)
#define SLOT_SIZE (65536u)
#define MARKER_SIZE (8u)
static const uint8_t marker[MARKER_SIZE] = {'P','Q','S','B','O','K','0','1'};
extern uint8_t _pqsb_journal_start[], _pqsb_journal_end[];
static bool journal_busy;

static uint32_t slot_address(mp_obj_t slot_obj) {
    if (!mp_obj_is_int(slot_obj)) {
        mp_raise_ValueError(MP_ERROR_TEXT("journal slot must be 0 or 1"));
    }
    mp_int_t slot = mp_obj_get_int(slot_obj);
    if (slot < 0 || slot > 1) {
        mp_raise_ValueError(MP_ERROR_TEXT("journal slot must be 0 or 1"));
    }
    if ((uintptr_t)_pqsb_journal_start != JOURNAL_START ||
        (uintptr_t)_pqsb_journal_end != JOURNAL_END) {
        mp_raise_OSError(MP_EIO);
    }
    return JOURNAL_START + (uint32_t)slot * SLOT_SIZE;
}

/* Exclude the existing flash-storage IRQ and USB access; SysTick priority 0
 * remains enabled for HAL timeout accounting. No allocation/VM callbacks while
 * locked. Existing STM32 flashbdev uses this same IRQ_PRI_FLASH exclusion.
 * Synchronous HAL operations may stall instruction fetch while flash is busy;
 * do not claim hard real-time timing or hardware power-fault recovery here.
 */
static uint32_t enter(void) {
    uint32_t prior = raise_irq_pri(IRQ_PRI_FLASH);
    if (journal_busy) {
        restore_irq_pri(prior);
        mp_raise_OSError(MP_EBUSY);
    }
    journal_busy = true;
    return prior;
}

static void leave(uint32_t prior) {
    journal_busy = false;
    restore_irq_pri(prior);
}

/* Return physical flash bytes, bypassing both filesystem cache and the MCU
 * data cache. Preserve its previous enable state; reset before re-enabling.
 * ECC flags cause an error; a non-returning ECC NMI is not recoverable here.
 */
static bool physical_read(uint32_t address, uint8_t *out, size_t length) {
    bool enabled = (FLASH->ACR & FLASH_ACR_DCEN) != 0;
    __HAL_FLASH_DATA_CACHE_DISABLE();
    __HAL_FLASH_DATA_CACHE_RESET();
    __DSB();
    __ISB();
    volatile const uint8_t *source = (volatile const uint8_t *)(uintptr_t)address;
    for (size_t i = 0; i < length; ++i) {
        out[i] = source[i];
    }
    __DSB();
    bool okay = !__HAL_FLASH_GET_FLAG(FLASH_FLAG_ECCC | FLASH_FLAG_ECCD);
    __HAL_FLASH_DATA_CACHE_RESET();
    if (enabled) {
        __HAL_FLASH_DATA_CACHE_ENABLE();
    }
    __DSB();
    __ISB();
    return okay;
}

static bool physical_matches(uint32_t address, const uint8_t *expected, size_t expected_length, size_t length) {
    uint8_t observed[256];
    for (size_t offset = 0; offset < length; offset += sizeof(observed)) {
        size_t count = MIN(sizeof(observed), length - offset);
        if (!physical_read(address + offset, observed, count)) {
            return false;
        }
        for (size_t i = 0; i < count; ++i) {
            if (observed[i] != pqsb_journal_expected(expected, expected_length, offset + i)) {
                return false;
            }
        }
    }
    return true;
}

static mp_obj_t journal_read(size_t n_args, const mp_obj_t *args) {
    uint32_t address = slot_address(args[0]);
    for (size_t i = 1; i < n_args; ++i) {
        if (!mp_obj_is_int(args[i])) {
            mp_raise_ValueError(MP_ERROR_TEXT("journal read range must be integers"));
        }
    }
    mp_int_t offset = n_args >= 2 ? mp_obj_get_int(args[1]) : 0;
    mp_int_t length = n_args >= 3 ? mp_obj_get_int(args[2]) : SLOT_SIZE;
    if (!pqsb_journal_valid_range(offset, length)) {
        mp_raise_ValueError(MP_ERROR_TEXT("journal read range outside slot"));
    }
    address += (uint32_t)offset;
    vstr_t result;
    vstr_init_len(&result, (size_t)length);
    uint32_t prior = enter();
    bool okay = physical_read(address, (uint8_t *)result.buf, (size_t)length);
    leave(prior);
    if (!okay) {
        vstr_clear(&result);
        mp_raise_OSError(MP_EIO);
    }
    return mp_obj_new_str_from_vstr(&mp_type_bytes, &result);
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(journal_read_obj, 1, 3, journal_read);

static mp_obj_t journal_commit_common(mp_obj_t slot_obj, mp_obj_t image_obj, bool compact) {
    uint32_t address = slot_address(slot_obj);
    /* Immutable bytes prevent an IRQ/DMA-backed mutable source changing after
     * validation; raw address views are deliberately not accepted. */
    if (!mp_obj_is_type(image_obj, &mp_type_bytes)) {
        mp_raise_ValueError(MP_ERROR_TEXT("journal image must be bytes"));
    }
    mp_buffer_info_t image;
    mp_get_buffer_raise(image_obj, &image, MP_BUFFER_READ);
    if (compact ? !pqsb_journal_valid_compact(image.buf, image.len)
            : (image.len != SLOT_SIZE || memcmp((uint8_t *)image.buf + SLOT_SIZE - MARKER_SIZE, marker, MARKER_SIZE))) {
        mp_raise_ValueError(MP_ERROR_TEXT("journal image length or marker"));
    }
    uint32_t prior = enter();
    /* Refuse an already reported ECC error rather than clearing evidence. */
    bool okay = !__HAL_FLASH_GET_FLAG(FLASH_FLAG_ECCC | FLASH_FLAG_ECCD);
    if (okay) {
        okay = flash_erase(address, SLOT_SIZE / sizeof(uint32_t)) == 0;
    }
    if (okay) {
        okay = physical_matches(address, NULL, 0, SLOT_SIZE);
    }
    /* Copy each program unit into an aligned stack buffer. Never use the odd
     * word read/modify/program fallback in flash_write; never program twice. */
    const uint8_t *source = image.buf;
    for (size_t offset = 0; okay && offset < SLOT_SIZE - MARKER_SIZE; offset += MARKER_SIZE) {
        uint64_t word;
        for (size_t i = 0; i < sizeof(word); ++i) {
            ((uint8_t *)&word)[i] = pqsb_journal_expected(source, image.len, offset + i);
        }
        okay = flash_write(address + offset, (const uint32_t *)&word, 2) == 0;
    }
    if (okay) {
        okay = physical_matches(address, source, image.len, SLOT_SIZE - MARKER_SIZE)
            && physical_matches(address + SLOT_SIZE - MARKER_SIZE, NULL, 0, MARKER_SIZE);
    }
    if (okay) {
        uint64_t word;
        memcpy(&word, marker, sizeof(word));
        okay = flash_write(address + SLOT_SIZE - MARKER_SIZE, (const uint32_t *)&word, 2) == 0;
    }
    if (okay) {
        okay = physical_matches(address, source, image.len, SLOT_SIZE);
    }
    leave(prior);
    if (!okay) {
        mp_raise_OSError(MP_EIO);
    }
    return mp_const_none;
}
static mp_obj_t journal_commit(mp_obj_t slot_obj, mp_obj_t image_obj) {
    return journal_commit_common(slot_obj, image_obj, false);
}
static MP_DEFINE_CONST_FUN_OBJ_2(journal_commit_obj, journal_commit);

/* Expand only one aligned program unit at a time; no full-slot heap buffer. */
static mp_obj_t journal_commit_compact(mp_obj_t slot_obj, mp_obj_t sealed_obj) {
    return journal_commit_common(slot_obj, sealed_obj, true);
}
static MP_DEFINE_CONST_FUN_OBJ_2(journal_commit_compact_obj, journal_commit_compact);

static mp_obj_t journal_info(void) {
    mp_obj_t info = mp_obj_new_dict(0);
    mp_obj_dict_store(info, MP_OBJ_NEW_QSTR(MP_QSTR_start), mp_obj_new_int_from_uint(JOURNAL_START));
    mp_obj_dict_store(info, MP_OBJ_NEW_QSTR(MP_QSTR_end), mp_obj_new_int_from_uint(JOURNAL_END));
    mp_obj_dict_store(info, MP_OBJ_NEW_QSTR(MP_QSTR_slot_size), MP_OBJ_NEW_SMALL_INT(SLOT_SIZE));
    mp_obj_dict_store(info, MP_OBJ_NEW_QSTR(MP_QSTR_slots), MP_OBJ_NEW_SMALL_INT(2));
    mp_obj_dict_store(info, MP_OBJ_NEW_QSTR(MP_QSTR_physical_power_faults_validated), mp_const_false);
    return info;
}
static MP_DEFINE_CONST_FUN_OBJ_0(journal_info_obj, journal_info);
static const mp_rom_map_elem_t globals_table[] = {
    {MP_ROM_QSTR(MP_QSTR___name__), MP_ROM_QSTR(MP_QSTR__pqsb_journal)},
    {MP_ROM_QSTR(MP_QSTR_read), MP_ROM_PTR(&journal_read_obj)},
    {MP_ROM_QSTR(MP_QSTR_commit), MP_ROM_PTR(&journal_commit_obj)},
    {MP_ROM_QSTR(MP_QSTR_commit_compact), MP_ROM_PTR(&journal_commit_compact_obj)},
    {MP_ROM_QSTR(MP_QSTR_info), MP_ROM_PTR(&journal_info_obj)},
};
static MP_DEFINE_CONST_DICT(journal_globals, globals_table);
const mp_obj_module_t pqsb_journal_module = {
    .base = {&mp_type_module}, .globals = (mp_obj_dict_t *)&journal_globals,
};
MP_REGISTER_MODULE(MP_QSTR__pqsb_journal, pqsb_journal_module, 1);
