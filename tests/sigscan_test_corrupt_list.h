/*
 * Functions to corrupt a list for testing
 *
 * Copyright (C) 2014-2026, Joachim Metz <joachim.metz@gmail.com>
 *
 * Refer to AUTHORS for acknowledgements.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#if !defined( _SIGSCAN_TEST_CORRUPT_LIST_H )
#define _SIGSCAN_TEST_CORRUPT_LIST_H

#include <common.h>
#include <types.h>

#include "sigscan_test_libcdata.h"
#include "sigscan_test_libcerror.h"

#if defined( __cplusplus )
extern "C" {
#endif

int sigscan_test_corrupt_list_after_element(
     libcdata_list_element_t *element,
     libcdata_list_element_t **orphaned_element,
     libcerror_error_t **error );

int sigscan_test_corrupt_list_free_orphaned_elements(
     libcdata_list_element_t **orphaned_element,
     int (*value_free_function)(
            intptr_t **value,
            libcerror_error_t **error ),
     libcerror_error_t **error );

#if defined( __cplusplus )
}
#endif

#endif /* !defined( _SIGSCAN_TEST_CORRUPT_LIST_H ) */

