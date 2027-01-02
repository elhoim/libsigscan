/*
 * Library scanner type test program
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

#include <common.h>
#include <file_stream.h>
#include <memory.h>
#include <narrow_string.h>
#include <system_string.h>
#include <types.h>
#include <wide_string.h>

#if defined( HAVE_STDLIB_H ) || defined( WINAPI )
#include <stdlib.h>
#endif

#include "sigscan_test_corrupt_list.h"
#include "sigscan_test_functions.h"
#include "sigscan_test_getopt.h"
#include "sigscan_test_libbfio.h"
#include "sigscan_test_libcdata.h"
#include "sigscan_test_libcerror.h"
#include "sigscan_test_libsigscan.h"
#include "sigscan_test_macros.h"
#include "sigscan_test_memory.h"
#include "sigscan_test_unused.h"

#include "../libsigscan/libsigscan_scan_state.h"
#include "../libsigscan/libsigscan_scan_tree.h"
#include "../libsigscan/libsigscan_scanner.h"

#if !defined( LIBSIGSCAN_HAVE_BFIO )

LIBSIGSCAN_EXTERN \
int libsigscan_scanner_scan_file_io_handle(
     libsigscan_scanner_t *scanner,
     libsigscan_scan_state_t *scan_state,
     libbfio_handle_t *file_io_handle,
     libcerror_error_t **error );

#endif /* !defined( LIBSIGSCAN_HAVE_BFIO ) */

#if defined( HAVE_WIDE_SYSTEM_CHARACTER ) && SIZEOF_WCHAR_T != 2 && SIZEOF_WCHAR_T != 4
#error Unsupported size of wchar_t
#endif

/* Define to make sigscan_test_scanner generate verbose output
 */
#define SIGSCAN_TEST_SCANNER_VERBOSE

uint8_t sigscan_test_scanner_data1[ 128 ] = {
	0x43, 0x6c, 0x69, 0x65, 0x6e, 0x74, 0x20, 0x55, 0x72, 0x6c, 0x43, 0x61, 0x63, 0x68, 0x65, 0x20,
	0x4d, 0x4d, 0x46, 0x20, 0x56, 0x65, 0x72, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

uint8_t sigscan_test_scanner_data2[ 128 ] = {
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x63, 0x6f, 0x6e, 0x65, 0x63, 0x74, 0x69, 0x78,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

uint8_t sigscan_test_scanner_data3[ 128 ] = {
	0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x65,
	0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x20, 0x6f, 0x66, 0x20, 0x75, 0x6e, 0x62, 0x6f, 0x75, 0x6e,
	0x64, 0x65, 0x64, 0x20, 0x70, 0x61, 0x74, 0x74, 0x65, 0x72, 0x6e, 0x20, 0x20, 0x20, 0x0a, 0x20,
	0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
	0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
	0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
	0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
	0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20 };

/* Tests the libsigscan_scanner_initialize function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner_initialize(
     void )
{
	libcerror_error_t *error        = NULL;
	libsigscan_scanner_t *scanner   = NULL;
	int result                      = 0;

#if defined( HAVE_SIGSCAN_TEST_MEMORY )
	int number_of_malloc_fail_tests = 2;
	int number_of_memset_fail_tests = 1;
	int test_number                 = 0;
#endif

	/* Test regular cases
	 */
	result = libsigscan_scanner_initialize(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_free(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libsigscan_scanner_initialize(
	          NULL,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	scanner = (libsigscan_scanner_t *) 0x12345678UL;

	result = libsigscan_scanner_initialize(
	          &scanner,
	          &error );

	scanner = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

#if defined( HAVE_SIGSCAN_TEST_MEMORY )

	for( test_number = 0;
	     test_number < number_of_malloc_fail_tests;
	     test_number++ )
	{
		/* Test libsigscan_scanner_initialize with malloc failing
		 */
		sigscan_test_malloc_attempts_before_fail = test_number;

		result = libsigscan_scanner_initialize(
		          &scanner,
		          &error );

		if( sigscan_test_malloc_attempts_before_fail != -1 )
		{
			sigscan_test_malloc_attempts_before_fail = -1;

			if( scanner != NULL )
			{
				libsigscan_scanner_free(
				 &scanner,
				 NULL );
			}
		}
		else
		{
			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			SIGSCAN_TEST_ASSERT_IS_NULL(
			 "scanner",
			 scanner );

			SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
	for( test_number = 0;
	     test_number < number_of_memset_fail_tests;
	     test_number++ )
	{
		/* Test libsigscan_scanner_initialize with memset failing
		 */
		sigscan_test_memset_attempts_before_fail = test_number;

		result = libsigscan_scanner_initialize(
		          &scanner,
		          &error );

		if( sigscan_test_memset_attempts_before_fail != -1 )
		{
			sigscan_test_memset_attempts_before_fail = -1;

			if( scanner != NULL )
			{
				libsigscan_scanner_free(
				 &scanner,
				 NULL );
			}
		}
		else
		{
			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			SIGSCAN_TEST_ASSERT_IS_NULL(
			 "scanner",
			 scanner );

			SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
#endif /* defined( HAVE_SIGSCAN_TEST_MEMORY ) */

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( scanner != NULL )
	{
		libsigscan_scanner_free(
		 &scanner,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_scanner_free function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner_free(
     void )
{
	libcerror_error_t *error = NULL;
	int result               = 0;

	/* Test error cases
	 */
	result = libsigscan_scanner_free(
	          NULL,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	return( 0 );
}

/* Tests the libsigscan_scanner_signal_abort function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner_signal_abort(
     libsigscan_scanner_t *scanner )
{
	libcerror_error_t *error = NULL;
	int result               = 0;

	/* Test regular cases
	 */
	result = libsigscan_scanner_signal_abort(
	          scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libsigscan_scanner_signal_abort(
	          NULL,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	return( 0 );
}

/* Tests the libsigscan_scanner_set_scan_buffer_size function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner_set_scan_buffer_size(
     libsigscan_scanner_t *scanner )
{
	libcerror_error_t *error = NULL;
	int result               = 0;

	/* Test regular cases
	 */
	result = libsigscan_scanner_set_scan_buffer_size(
	          scanner,
	          128,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libsigscan_scanner_set_scan_buffer_size(
	          NULL,
	          128,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scanner_set_scan_buffer_size(
	          scanner,
	          0,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scanner_set_scan_buffer_size(
	          scanner,
	          (size_t) SIZE_MAX + 1,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	return( 0 );
}

/* Tests the libsigscan_scanner_add_signature function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner_add_signature(
     libsigscan_scanner_t *scanner )
{
	libcerror_error_t *error = NULL;
	int result               = 0;

	/* Test regular cases
	 */
	result = libsigscan_scanner_add_signature(
	          scanner,
	          "test1",
	          6,
	          0,
	          (uint8_t *) "pattern",
	          7,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libsigscan_scanner_add_signature(
	          NULL,
	          "test1",
	          6,
	          0,
	          (uint8_t *) "pattern",
	          7,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          NULL,
	          5,
	          0,
	          (uint8_t *) "pattern",
	          7,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "test1",
	          6,
	          0,
	          NULL,
	          7,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	return( 0 );
}

/* Tests the libsigscan_scanner_scan_start function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner_scan_start(
     libsigscan_scanner_t *scanner )
{
	libcerror_error_t *error            = NULL;
	libsigscan_scan_state_t *scan_state = NULL;
	int result                          = 0;

	/* Initialize test
	 */
	result = libsigscan_scan_state_initialize(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_scanner_scan_start(
	          scanner,
	          scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libsigscan_scanner_scan_start(
	          NULL,
	          scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scanner_scan_start(
	          scanner,
	          NULL,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Clean up
	 */
	result = libsigscan_scan_state_free(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( scan_state != NULL )
	{
		libsigscan_scan_state_free(
		 &scan_state,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_scanner_scan_stop function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner_scan_stop(
     libsigscan_scanner_t *scanner )
{
	libcerror_error_t *error            = NULL;
	libsigscan_scan_state_t *scan_state = NULL;
	int result                          = 0;

	/* Initialize test
	 */
	result = libsigscan_scan_state_initialize(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_scan_start(
	          scanner,
	          scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_scanner_scan_stop(
	          scanner,
	          scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libsigscan_scanner_scan_stop(
	          NULL,
	          scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scanner_scan_stop(
	          scanner,
	          NULL,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Clean up
	 */
	result = libsigscan_scan_state_free(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( scan_state != NULL )
	{
		libsigscan_scan_state_free(
		 &scan_state,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_scanner_scan_buffer function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner_scan_buffer(
     libsigscan_scanner_t *scanner )
{
	uint8_t buffer[ 128 ];

	libcerror_error_t *error            = NULL;
	libsigscan_scan_state_t *scan_state = NULL;
	void *memset_result                 = NULL;
	int result                          = 0;

	/* Initialize test
	 */
	memset_result = memory_set(
	                 buffer,
	                 0,
	                 sizeof( uint8_t ) * 128 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "memset_result",
	 memset_result );

	result = libsigscan_scan_state_initialize(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_state_set_data_size(
	          scan_state,
	          64,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_scan_start(
	          scanner,
	          scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_scanner_scan_buffer(
	          scanner,
	          scan_state,
	          buffer,
	          128,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libsigscan_scanner_scan_buffer(
	          NULL,
	          scan_state,
	          buffer,
	          128,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scanner_scan_buffer(
	          scanner,
	          NULL,
	          buffer,
	          128,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scanner_scan_buffer(
	          scanner,
	          scan_state,
	          NULL,
	          128,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Clean up
	 */
	result = libsigscan_scanner_scan_stop(
	          scanner,
	          scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_state_free(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( scan_state != NULL )
	{
		libsigscan_scan_state_free(
		 &scan_state,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_scanner_scan_file function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner_scan_file(
     const system_character_t *source )
{
	char narrow_source[ 256 ];

	libcerror_error_t *error            = NULL;
	libsigscan_scan_state_t *scan_state = NULL;
	libsigscan_scanner_t *scanner       = NULL;
	int result                          = 0;

	/* Initialize test
	 */
	result = sigscan_test_get_narrow_source(
	          source,
	          narrow_source,
	          256,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_initialize(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_state_initialize(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_scanner_scan_file(
	          scanner,
	          scan_state,
	          narrow_source,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libsigscan_scanner_scan_file(
	          NULL,
	          scan_state,
	          narrow_source,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scanner_scan_file(
	          scanner,
	          NULL,
	          narrow_source,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scanner_scan_file(
	          scanner,
	          scan_state,
	          NULL,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Clean up
	 */
	result = libsigscan_scan_state_free(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_free(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( scan_state != NULL )
	{
		libsigscan_scan_state_free(
		 &scan_state,
		 NULL );
	}
	if( scanner != NULL )
	{
		libsigscan_scanner_free(
		 &scanner,
		 NULL );
	}
	return( 0 );
}

#if defined( HAVE_WIDE_CHARACTER_TYPE )

/* Tests the libsigscan_scanner_scan_file_wide function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner_scan_file_wide(
     const system_character_t *source )
{
	wchar_t wide_source[ 256 ];

	libcerror_error_t *error            = NULL;
	libsigscan_scan_state_t *scan_state = NULL;
	libsigscan_scanner_t *scanner       = NULL;
	int result                          = 0;

	/* Initialize test
	 */
	result = sigscan_test_get_wide_source(
	          source,
	          wide_source,
	          256,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_initialize(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_state_initialize(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_scanner_scan_file_wide(
	          scanner,
	          scan_state,
	          wide_source,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libsigscan_scanner_scan_file_wide(
	          NULL,
	          scan_state,
	          wide_source,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scanner_scan_file_wide(
	          scanner,
	          NULL,
	          wide_source,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scanner_scan_file_wide(
	          scanner,
	          scan_state,
	          NULL,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Clean up
	 */
	result = libsigscan_scan_state_free(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_free(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( scan_state != NULL )
	{
		libsigscan_scan_state_free(
		 &scan_state,
		 NULL );
	}
	if( scanner != NULL )
	{
		libsigscan_scanner_free(
		 &scanner,
		 NULL );
	}
	return( 0 );
}

#endif /* defined( HAVE_WIDE_CHARACTER_TYPE ) */

/* Tests the libsigscan_scanner_scan_file_io_handle function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner_scan_file_io_handle(
     const system_character_t *source )
{
	libbfio_handle_t *file_io_handle    = NULL;
	libcerror_error_t *error            = NULL;
	libsigscan_scan_state_t *scan_state = NULL;
	libsigscan_scanner_t *scanner       = NULL;
	size_t string_length                = 0;
	int result                          = 0;

	/* Initialize test
	 */
	result = libbfio_file_initialize(
	          &file_io_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "file_io_handle",
	 file_io_handle );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	string_length = system_string_length(
	                 source );

#if defined( HAVE_WIDE_SYSTEM_CHARACTER )
	result = libbfio_file_set_name_wide(
	          file_io_handle,
	          source,
	          string_length,
	          &error );
#else
	result = libbfio_file_set_name(
	          file_io_handle,
	          source,
	          string_length,
	          &error );
#endif
	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_initialize(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_state_initialize(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_scanner_scan_file_io_handle(
	          scanner,
	          scan_state,
	          file_io_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libsigscan_scanner_scan_file_io_handle(
	          NULL,
	          scan_state,
	          file_io_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scanner_scan_file_io_handle(
	          scanner,
	          NULL,
	          file_io_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scanner_scan_file_io_handle(
	          scanner,
	          scan_state,
	          NULL,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Clean up
	 */
	result = libsigscan_scan_state_free(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_free(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libbfio_handle_free(
	          &file_io_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "file_io_handle",
	 file_io_handle );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( scan_state != NULL )
	{
		libsigscan_scan_state_free(
		 &scan_state,
		 NULL );
	}
	if( scanner != NULL )
	{
		libsigscan_scanner_free(
		 &scanner,
		 NULL );
	}
	if( file_io_handle != NULL )
	{
		libbfio_handle_free(
		 &file_io_handle,
		 NULL );
	}
	return( 0 );
}

/* Tests scanning a header signature
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner1(
     void )
{
	libcerror_error_t *error            = NULL;
	libsigscan_scan_state_t *scan_state = NULL;
	libsigscan_scanner_t *scanner       = NULL;
	int number_of_results               = 0;
	int result                          = 0;

	/* Initialize test
	 */
	result = libsigscan_scanner_initialize(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "test1",
	          6,
	          0,
	          (uint8_t *) "Client UrlCache MMF Ver ",
	          24,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_set_scan_buffer_size(
	          scanner,
	          64,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_state_initialize(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_scan_state_set_data_size(
	          scan_state,
	          64,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_scan_start(
	          scanner,
	          scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_scan_buffer(
	          scanner,
	          scan_state,
	          sigscan_test_scanner_data1,
	          128,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_scan_stop(
	          scanner,
	          scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_state_get_number_of_results(
	          scan_state,
	          &number_of_results,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "number_of_results",
	 number_of_results,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Clean up
	 */
	result = libsigscan_scan_state_free(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_free(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( scan_state != NULL )
	{
		libsigscan_scan_state_free(
		 &scan_state,
		 NULL );
	}
	if( scanner != NULL )
	{
		libsigscan_scanner_free(
		 &scanner,
		 NULL );
	}
	return( 0 );
}

/* Tests scanning a footer signature
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner2(
     void )
{
	libcerror_error_t *error            = NULL;
	libsigscan_scan_state_t *scan_state = NULL;
	libsigscan_scanner_t *scanner       = NULL;
	int number_of_results               = 0;
	int result                          = 0;

	/* Initialize test
	 */
	result = libsigscan_scanner_initialize(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_set_scan_buffer_size(
	          scanner,
	          64,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "test1",
	          6,
	          8,
	          (uint8_t *) "conectix",
	          8,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_END,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_state_initialize(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_scan_state_set_data_size(
	          scan_state,
	          64,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_scan_start(
	          scanner,
	          scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_scan_buffer(
	          scanner,
	          scan_state,
	          sigscan_test_scanner_data2,
	          128,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_scan_stop(
	          scanner,
	          scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_state_get_number_of_results(
	          scan_state,
	          &number_of_results,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "number_of_results",
	 number_of_results,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Clean up
	 */
	result = libsigscan_scan_state_free(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_free(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( scan_state != NULL )
	{
		libsigscan_scan_state_free(
		 &scan_state,
		 NULL );
	}
	if( scanner != NULL )
	{
		libsigscan_scanner_free(
		 &scanner,
		 NULL );
	}
	return( 0 );
}

/* Tests scanning an unbounded signature
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner3(
     void )
{
	libcerror_error_t *error            = NULL;
	libsigscan_scan_state_t *scan_state = NULL;
	libsigscan_scanner_t *scanner       = NULL;
	int number_of_results               = 0;
	int result                          = 0;

	/* Initialize test
	 */
	result = libsigscan_scanner_initialize(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_set_scan_buffer_size(
	          scanner,
	          64,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "test1",
	          6,
	          0,
	          (uint8_t *) "example of unbounded pattern",
	          28,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_state_initialize(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_scan_state_set_data_size(
	          scan_state,
	          64,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_scan_start(
	          scanner,
	          scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_scan_buffer(
	          scanner,
	          scan_state,
	          sigscan_test_scanner_data3,
	          128,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_scan_stop(
	          scanner,
	          scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_state_get_number_of_results(
	          scan_state,
	          &number_of_results,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "number_of_results",
	 number_of_results,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Clean up
	 */
	result = libsigscan_scan_state_free(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_free(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Initialize test
	 */
	result = libsigscan_scanner_initialize(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_set_scan_buffer_size(
	          scanner,
	          64,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "test1",
	          6,
	          0,
	          (uint8_t *) "example of unbounded pattern",
	          28,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "test2",
	          6,
	          0,
	          (uint8_t *) "another example",
	          15,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_state_initialize(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_scan_state_set_data_size(
	          scan_state,
	          64,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_scan_start(
	          scanner,
	          scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_scan_buffer(
	          scanner,
	          scan_state,
	          sigscan_test_scanner_data3,
	          128,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_scan_stop(
	          scanner,
	          scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_state_get_number_of_results(
	          scan_state,
	          &number_of_results,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "number_of_results",
	 number_of_results,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Clean up
	 */
	result = libsigscan_scan_state_free(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_free(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( scan_state != NULL )
	{
		libsigscan_scan_state_free(
		 &scan_state,
		 NULL );
	}
	if( scanner != NULL )
	{
		libsigscan_scanner_free(
		 &scanner,
		 NULL );
	}
	return( 0 );
}

/* Tests scanning an unbounded signature
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner4(
     void )
{
	libcerror_error_t *error            = NULL;
	libsigscan_scan_state_t *scan_state = NULL;
	libsigscan_scanner_t *scanner       = NULL;
	int number_of_results               = 0;
	int result                          = 0;

	/* Initialize test
	 */
	result = libsigscan_scanner_initialize(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_set_scan_buffer_size(
	          scanner,
	          64,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "apache_access0",
	          15,
	          0,
	          (uint8_t *) "\"CONNECT ",
	          9,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "apache_access1",
	          15,
	          0,
	          (uint8_t *) "\"DELETE ",
	          8,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "apache_access2",
	          15,
	          0,
	          (uint8_t *) "\"GET ",
	          5,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "apache_access3",
	          15,
	          0,
	          (uint8_t *) "\"HEAD ",
	          6,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "apache_access4",
	          15,
	          0,
	          (uint8_t *) " HTTP/",
	          6,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "apache_access5",
	          15,
	          0,
	          (uint8_t *) "\"OPTIONS ",
	          9,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "apache_access6",
	          15,
	          0,
	          (uint8_t *) "\"PATCH ",
	          7,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "apache_access7",
	          15,
	          0,
	          (uint8_t *) "\"POST ",
	          6,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "apache_access8",
	          15,
	          0,
	          (uint8_t *) "\"PUT ",
	          5,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "apache_access9",
	          15,
	          0,
	          (uint8_t *) "\"TRACE ",
	          7,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "confluence_access0",
	          19,
	          0,
	          (uint8_t *) " CONNECT ",
	          9,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "confluence_access1",
	          19,
	          0,
	          (uint8_t *) " DELETE ",
	          8,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "confluence_access2",
	          19,
	          0,
	          (uint8_t *) " GET ",
	          5,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "confluence_access3",
	          19,
	          0,
	          (uint8_t *) " HEAD ",
	          6,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "confluence_access4",
	          19,
	          0,
	          (uint8_t *) " HTTP/",
	          6,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "confluence_access5",
	          19,
	          0,
	          (uint8_t *) " OPTIONS ",
	          9,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "confluence_access6",
	          19,
	          0,
	          (uint8_t *) " PATCH ",
	          7,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "confluence_access7",
	          19,
	          0,
	          (uint8_t *) " POST ",
	          6,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "confluence_access8",
	          19,
	          0,
	          (uint8_t *) " PUT ",
	          5,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "confluence_access9",
	          19,
	          0,
	          (uint8_t *) " TRACE ",
	          7,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_state_initialize(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_scan_state_set_data_size(
	          scan_state,
	          64,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_scan_start(
	          scanner,
	          scan_state,
	          &error );

SIGSCAN_TEST_FPRINT_ERROR( error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_scan_buffer(
	          scanner,
	          scan_state,
	          sigscan_test_scanner_data3,
	          128,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_scan_stop(
	          scanner,
	          scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_state_get_number_of_results(
	          scan_state,
	          &number_of_results,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "number_of_results",
	 number_of_results,
	 0 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Clean up
	 */
	result = libsigscan_scan_state_free(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_state",
	 scan_state );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_free(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( scan_state != NULL )
	{
		libsigscan_scan_state_free(
		 &scan_state,
		 NULL );
	}
	if( scanner != NULL )
	{
		libsigscan_scanner_free(
		 &scanner,
		 NULL );
	}
	return( 0 );
}

/* Tests scanning file IO handles with header, footer, overlapping, encapsulated,
 * unbounded across buffer boundary, and duplicate signatures
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner5(
     void )
{
	uint8_t buffer[ 256 ];

	libbfio_handle_t *file_io_handle    = NULL;
	libcerror_error_t *error            = NULL;
	libsigscan_scan_state_t *scan_state = NULL;
	libsigscan_scanner_t *scanner       = NULL;
	void *memcpy_result                 = NULL;
	void *memset_result                 = NULL;
	int number_of_results               = 0;
	int result                          = 0;

	memset_result = memory_set(
	                 buffer,
	                 'A',
	                 sizeof( buffer ) );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "memset_result",
	 memset_result );

	/* Place header at 0, unbounded at 80, footer at 256 - 16 = 240
	 */
	memcpy_result = memory_copy(
	                 buffer,
	                 "HDR1",
	                 4 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "memcpy_result",
	 memcpy_result );

	memcpy_result = memory_copy(
	                 &( buffer[ 80 ] ),
	                 "UNBOUND",
	                 7 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "memcpy_result",
	 memcpy_result );

	memcpy_result = memory_copy(
	                 &( buffer[ 240 ] ),
	                 "FTR1",
	                 4 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "memcpy_result",
	 memcpy_result );

	/* Case 1: disjoint header + footer with small buffer size and duplicate pattern
	 */
	result = libsigscan_scanner_initialize(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scanner_set_scan_buffer_size(
	          scanner,
	          64,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "hdr",
	          3,
	          0,
	          (uint8_t *) "HDR1",
	          4,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	/* Add duplicate pattern with second identifier
	 */
	result = libsigscan_scanner_add_signature(
	          scanner,
	          "hdr_dup",
	          7,
	          0,
	          (uint8_t *) "HDR1",
	          4,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "ftr",
	          3,
	          16,
	          (uint8_t *) "FTR1",
	          4,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_END,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libbfio_memory_range_initialize(
	          &file_io_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libbfio_memory_range_set(
	          file_io_handle,
	          buffer,
	          sizeof( buffer ),
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scan_state_initialize(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scanner_scan_file_io_handle(
	          scanner,
	          scan_state,
	          file_io_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_state_get_number_of_results(
	          scan_state,
	          &number_of_results,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "number_of_results",
	 number_of_results,
	 3 );

	/* Test error cases on scan_file_io_handle
	 */
	result = libsigscan_scanner_scan_file_io_handle(
	          NULL,
	          scan_state,
	          file_io_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scanner_scan_file_io_handle(
	          scanner,
	          scan_state,
	          NULL,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scanner_scan_file_io_handle(
	          scanner,
	          NULL,
	          file_io_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Case 2: header + footer overlapping (small buffer of 16 bytes)
	 */
	result = libsigscan_scan_state_free(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libbfio_handle_free(
	          &file_io_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scanner_free(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scanner_initialize(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "hdr",
	          3,
	          0,
	          (uint8_t *) "HDR1",
	          4,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "ftr_overlap",
	          11,
	          14,
	          (uint8_t *) "AAAA",
	          4,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_END,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libbfio_memory_range_initialize(
	          &file_io_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libbfio_memory_range_set(
	          file_io_handle,
	          buffer,
	          16,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scan_state_initialize(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scanner_scan_file_io_handle(
	          scanner,
	          scan_state,
	          file_io_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	/* Case 3: header + unbounded signature across buffer boundary
	 */
	result = libsigscan_scan_state_free(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libbfio_handle_free(
	          &file_io_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scanner_free(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scanner_initialize(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scanner_set_scan_buffer_size(
	          scanner,
	          64,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "hdr",
	          3,
	          0,
	          (uint8_t *) "HDR1",
	          4,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "unbnd",
	          5,
	          0,
	          (uint8_t *) "UNBOUND",
	          7,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libbfio_memory_range_initialize(
	          &file_io_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libbfio_memory_range_set(
	          file_io_handle,
	          buffer,
	          sizeof( buffer ),
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scan_state_initialize(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scanner_scan_file_io_handle(
	          scanner,
	          scan_state,
	          file_io_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scan_state_get_number_of_results(
	          scan_state,
	          &number_of_results,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "number_of_results",
	 number_of_results,
	 2 );

	/* Clean up
	 */
	result = libsigscan_scan_state_free(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libbfio_handle_free(
	          &file_io_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scanner_free(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( scan_state != NULL )
	{
		libsigscan_scan_state_free(
		 &scan_state,
		 NULL );
	}
	if( file_io_handle != NULL )
	{
		libbfio_handle_free(
		 &file_io_handle,
		 NULL );
	}
	if( scanner != NULL )
	{
		libsigscan_scanner_free(
		 &scanner,
		 NULL );
	}
	return( 0 );
}

/* Data of a test file IO handle that can be made to fail
 */
typedef struct sigscan_test_scanner_io_handle sigscan_test_scanner_io_handle_t;

struct sigscan_test_scanner_io_handle
{
	/* The data
	 */
	uint8_t data[ 256 ];

	/* The current offset
	 */
	off64_t offset;

	/* Value to indicate the handle is open
	 */
	int is_open;

	/* Value to indicate get size should fail
	 */
	int get_size_fails;

	/* Value to indicate close should fail
	 */
	int close_fails;

	/* The number of seek attempts before one fails or -1 to not fail
	 */
	int seek_attempts_before_fail;

	/* The number of read attempts before one fails or -1 to not fail
	 */
	int read_attempts_before_fail;
};

/* Opens a test file IO handle
 * Returns 1 if successful or -1 on error
 */
int sigscan_test_scanner_io_handle_open(
     intptr_t *io_handle,
     int access_flags SIGSCAN_TEST_ATTRIBUTE_UNUSED,
     libcerror_error_t **error SIGSCAN_TEST_ATTRIBUTE_UNUSED )
{
	SIGSCAN_TEST_UNREFERENCED_PARAMETER( access_flags )
	SIGSCAN_TEST_UNREFERENCED_PARAMETER( error )

	( (sigscan_test_scanner_io_handle_t *) io_handle )->is_open = 1;

	return( 1 );
}

/* Closes a test file IO handle
 * Returns 0 if successful or -1 on error
 */
int sigscan_test_scanner_io_handle_close(
     intptr_t *io_handle,
     libcerror_error_t **error SIGSCAN_TEST_ATTRIBUTE_UNUSED )
{
	SIGSCAN_TEST_UNREFERENCED_PARAMETER( error )

	( (sigscan_test_scanner_io_handle_t *) io_handle )->is_open = 0;

	if( ( (sigscan_test_scanner_io_handle_t *) io_handle )->close_fails != 0 )
	{
		return( -1 );
	}
	return( 0 );
}

/* Reads from a test file IO handle
 * Returns the number of bytes read or -1 on error
 */
ssize_t sigscan_test_scanner_io_handle_read(
         intptr_t *io_handle,
         uint8_t *buffer,
         size_t size,
         libcerror_error_t **error SIGSCAN_TEST_ATTRIBUTE_UNUSED )
{
	sigscan_test_scanner_io_handle_t *test_io_handle = NULL;
	size_t data_offset                               = 0;

	SIGSCAN_TEST_UNREFERENCED_PARAMETER( error )

	test_io_handle = (sigscan_test_scanner_io_handle_t *) io_handle;

	if( test_io_handle->read_attempts_before_fail == 0 )
	{
		return( -1 );
	}
	else if( test_io_handle->read_attempts_before_fail > 0 )
	{
		test_io_handle->read_attempts_before_fail--;
	}
	data_offset = (size_t) test_io_handle->offset;

	if( data_offset >= 256 )
	{
		return( 0 );
	}
	if( size > ( 256 - data_offset ) )
	{
		size = 256 - data_offset;
	}
	if( memory_copy(
	     buffer,
	     &( test_io_handle->data[ data_offset ] ),
	     size ) == NULL )
	{
		return( -1 );
	}
	test_io_handle->offset += size;

	return( (ssize_t) size );
}

/* Seeks an offset in a test file IO handle
 * Returns the offset if successful or -1 on error
 */
off64_t sigscan_test_scanner_io_handle_seek_offset(
         intptr_t *io_handle,
         off64_t offset,
         int whence SIGSCAN_TEST_ATTRIBUTE_UNUSED,
         libcerror_error_t **error SIGSCAN_TEST_ATTRIBUTE_UNUSED )
{
	sigscan_test_scanner_io_handle_t *test_io_handle = NULL;

	SIGSCAN_TEST_UNREFERENCED_PARAMETER( whence )
	SIGSCAN_TEST_UNREFERENCED_PARAMETER( error )

	test_io_handle = (sigscan_test_scanner_io_handle_t *) io_handle;

	if( test_io_handle->seek_attempts_before_fail == 0 )
	{
		return( -1 );
	}
	else if( test_io_handle->seek_attempts_before_fail > 0 )
	{
		test_io_handle->seek_attempts_before_fail--;
	}
	test_io_handle->offset = offset;

	return( offset );
}

/* Determines if a test file IO handle is open
 * Returns 1 if open or 0 if not
 */
int sigscan_test_scanner_io_handle_is_open(
     intptr_t *io_handle,
     libcerror_error_t **error SIGSCAN_TEST_ATTRIBUTE_UNUSED )
{
	SIGSCAN_TEST_UNREFERENCED_PARAMETER( error )

	return( ( (sigscan_test_scanner_io_handle_t *) io_handle )->is_open );
}

/* Retrieves the size of a test file IO handle
 * Returns 1 if successful or -1 on error
 */
int sigscan_test_scanner_io_handle_get_size(
     intptr_t *io_handle,
     size64_t *size,
     libcerror_error_t **error SIGSCAN_TEST_ATTRIBUTE_UNUSED )
{
	SIGSCAN_TEST_UNREFERENCED_PARAMETER( error )

	if( ( (sigscan_test_scanner_io_handle_t *) io_handle )->get_size_fails != 0 )
	{
		return( -1 );
	}
	*size = 256;

	return( 1 );
}

/* Creates a scanner with a header and a footer signature
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner_create_with_signatures(
     libsigscan_scanner_t **scanner_reference )
{
	libcerror_error_t *error      = NULL;
	libsigscan_scanner_t *scanner = NULL;
	int result                    = 0;

	result = libsigscan_scanner_initialize(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_set_scan_buffer_size(
	          scanner,
	          64,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "hdr",
	          3,
	          0,
	          (uint8_t *) "HDR1",
	          4,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* The footer pattern has the size of the scan buffer
	 */
	result = libsigscan_scanner_add_signature(
	          scanner,
	          "ftr",
	          3,
	          200,
	          (uint8_t *) "FOOTER0123456789FOOTER0123456789FOOTER0123456789FOOTER0123456789",
	          64,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_END,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	*scanner_reference = scanner;

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( scanner != NULL )
	{
		libsigscan_scanner_free(
		 &scanner,
		 NULL );
	}
	return( 0 );
}

/* Tests the error cases of the libsigscan_scanner_scan_file_io_handle function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner_scan_file_io_handle_errors(
     void )
{
	sigscan_test_scanner_io_handle_t io_handle;

	libbfio_handle_t *file_io_handle    = NULL;
	libcerror_error_t *error            = NULL;
	libsigscan_scan_state_t *scan_state = NULL;
	libsigscan_scanner_t *scanner       = NULL;
	void *memcpy_result                 = NULL;
	void *memset_result                 = NULL;
	int number_of_results               = 0;
	int result                          = 0;
	int test_number                     = 0;

#if defined( HAVE_SIGSCAN_TEST_MEMORY )
	int number_of_malloc_fail_tests     = 4096;
	int stop_test                       = 0;
#endif

	/* Initialize test
	 */
	memset_result = memory_set(
	                 io_handle.data,
	                 'A',
	                 256 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "memset_result",
	 memset_result );

	memcpy_result = memory_copy(
	                 &( io_handle.data[ 0 ] ),
	                 "HDR1",
	                 4 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "memcpy_result",
	 memcpy_result );

	memcpy_result = memory_copy(
	                 &( io_handle.data[ 56 ] ),
	                 "FOOTER0123456789FOOTER0123456789FOOTER0123456789FOOTER0123456789",
	                 64 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "memcpy_result",
	 memcpy_result );

	/* Test number 0 is the regular case, the other test numbers make:
	 * 1: get size, 2: seek of the data, 3: seek of the footer range,
	 * 4: read of the data, 5: read of the footer range and 6: close fail
	 */
	for( test_number = 0;
	     test_number <= 6;
	     test_number++ )
	{
		io_handle.offset                    = 0;
		io_handle.is_open                   = 0;
		io_handle.get_size_fails            = (int) ( test_number == 1 );
		io_handle.close_fails               = (int) ( test_number == 6 );
		io_handle.seek_attempts_before_fail = -1;
		io_handle.read_attempts_before_fail = -1;

		if( ( test_number == 2 )
		 || ( test_number == 3 ) )
		{
			io_handle.seek_attempts_before_fail = test_number - 2;
		}
		/* The data and the footer range are each read in 1 buffer
		 */
		if( ( test_number == 4 )
		 || ( test_number == 5 ) )
		{
			io_handle.read_attempts_before_fail = test_number - 4;
		}
		/* A new file IO handle is used since it caches the size
		 */
		result = libbfio_handle_initialize(
		          &file_io_handle,
		          (intptr_t *) &io_handle,
		          NULL,
		          NULL,
		          &sigscan_test_scanner_io_handle_open,
		          &sigscan_test_scanner_io_handle_close,
		          &sigscan_test_scanner_io_handle_read,
		          NULL,
		          &sigscan_test_scanner_io_handle_seek_offset,
		          NULL,
		          &sigscan_test_scanner_io_handle_is_open,
		          &sigscan_test_scanner_io_handle_get_size,
		          0,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = sigscan_test_scanner_create_with_signatures(
		          &scanner );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		result = libsigscan_scan_state_initialize(
		          &scan_state,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_scanner_scan_file_io_handle(
		          scanner,
		          scan_state,
		          file_io_handle,
		          &error );

		if( test_number == 0 )
		{
			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 1 );

			SIGSCAN_TEST_ASSERT_IS_NULL(
			 "error",
			 error );

			result = libsigscan_scan_state_get_number_of_results(
			          scan_state,
			          &number_of_results,
			          &error );

			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 1 );

			SIGSCAN_TEST_ASSERT_IS_NULL(
			 "error",
			 error );

			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "number_of_results",
			 number_of_results,
			 2 );
		}
		else
		{
			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
		/* The file IO handle must be closed again
		 */
		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "io_handle.is_open",
		 io_handle.is_open,
		 0 );

		result = libsigscan_scan_state_free(
		          &scan_state,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_scanner_free(
		          &scanner,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );
		result = libbfio_handle_free(
		          &file_io_handle,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );
	}
	io_handle.get_size_fails            = 0;
	io_handle.close_fails               = 0;
	io_handle.seek_attempts_before_fail = -1;
	io_handle.read_attempts_before_fail = -1;

#if defined( HAVE_SIGSCAN_TEST_MEMORY )

	for( test_number = 0;
	     test_number < number_of_malloc_fail_tests;
	     test_number++ )
	{
		result = libbfio_handle_initialize(
		          &file_io_handle,
		          (intptr_t *) &io_handle,
		          NULL,
		          NULL,
		          &sigscan_test_scanner_io_handle_open,
		          &sigscan_test_scanner_io_handle_close,
		          &sigscan_test_scanner_io_handle_read,
		          NULL,
		          &sigscan_test_scanner_io_handle_seek_offset,
		          NULL,
		          &sigscan_test_scanner_io_handle_is_open,
		          &sigscan_test_scanner_io_handle_get_size,
		          0,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = sigscan_test_scanner_create_with_signatures(
		          &scanner );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		result = libsigscan_scan_state_initialize(
		          &scan_state,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		/* Test libsigscan_scanner_scan_file_io_handle with malloc failing
		 */
		sigscan_test_malloc_attempts_before_fail = test_number;

		result = libsigscan_scanner_scan_file_io_handle(
		          scanner,
		          scan_state,
		          file_io_handle,
		          &error );

		if( sigscan_test_malloc_attempts_before_fail != -1 )
		{
			sigscan_test_malloc_attempts_before_fail = -1;

			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 1 );

			SIGSCAN_TEST_ASSERT_IS_NULL(
			 "error",
			 error );

			stop_test = 1;
		}
		else
		{
			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
		result = libsigscan_scan_state_free(
		          &scan_state,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_scanner_free(
		          &scanner,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );
		result = libbfio_handle_free(
		          &file_io_handle,
		          &error );
		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		/* Stop if there were no more allocations to fail
		 */
		if( stop_test != 0 )
		{
			break;
		}
	}
#endif /* defined( HAVE_SIGSCAN_TEST_MEMORY ) */

	return( 1 );

on_error:
#if defined( HAVE_SIGSCAN_TEST_MEMORY )
	sigscan_test_malloc_attempts_before_fail = -1;

#endif
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( scan_state != NULL )
	{
		libsigscan_scan_state_free(
		 &scan_state,
		 NULL );
	}
	if( file_io_handle != NULL )
	{
		libbfio_handle_free(
		 &file_io_handle,
		 NULL );
	}
	if( scanner != NULL )
	{
		libsigscan_scanner_free(
		 &scanner,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_scanner_scan_file function with a created file
 * and with memory allocations failing
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner_scan_created_file(
     void )
{
	libcerror_error_t *error            = NULL;
	libsigscan_scan_state_t *scan_state = NULL;
	libsigscan_scanner_t *scanner       = NULL;
	FILE *file_stream                   = NULL;
	int number_of_results               = 0;
	int result                          = 0;

#if defined( HAVE_SIGSCAN_TEST_MEMORY )
	int number_of_malloc_fail_tests     = 4096;
	int test_number                     = 0;
#endif

	/* Initialize test
	 */
	file_stream = file_stream_open(
	               "sigscan_test_scanner.bin",
	               "wb" );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "file_stream",
	 file_stream );

	result = (int) file_stream_write(
	                file_stream,
	                "HDR1",
	                4 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 4 );

	result = file_stream_close(
	          file_stream );

	file_stream = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	result = sigscan_test_scanner_create_with_signatures(
	          &scanner );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scan_state_initialize(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

#if defined( HAVE_SIGSCAN_TEST_MEMORY )

	for( test_number = 0;
	     test_number < number_of_malloc_fail_tests;
	     test_number++ )
	{
		/* Test libsigscan_scanner_scan_file with malloc failing
		 */
		sigscan_test_malloc_attempts_before_fail = test_number;

		result = libsigscan_scanner_scan_file(
		          scanner,
		          scan_state,
		          "sigscan_test_scanner.bin",
		          &error );

		if( sigscan_test_malloc_attempts_before_fail != -1 )
		{
			sigscan_test_malloc_attempts_before_fail = -1;

			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 1 );

			SIGSCAN_TEST_ASSERT_IS_NULL(
			 "error",
			 error );

			break;
		}
		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );

		result = libsigscan_scan_state_free(
		          &scan_state,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_scan_state_initialize(
		          &scan_state,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );
	}
	result = libsigscan_scan_state_free(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_state_initialize(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

#endif /* defined( HAVE_SIGSCAN_TEST_MEMORY ) */

	/* Test regular case
	 */
	result = libsigscan_scanner_scan_file(
	          scanner,
	          scan_state,
	          "sigscan_test_scanner.bin",
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_state_get_number_of_results(
	          scan_state,
	          &number_of_results,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "number_of_results",
	 number_of_results,
	 1 );

	result = libsigscan_scan_state_free(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_free(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
#if defined( HAVE_SIGSCAN_TEST_MEMORY )
	sigscan_test_malloc_attempts_before_fail = -1;

#endif
	if( file_stream != NULL )
	{
		file_stream_close(
		 file_stream );
	}
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( scan_state != NULL )
	{
		libsigscan_scan_state_free(
		 &scan_state,
		 NULL );
	}
	if( scanner != NULL )
	{
		libsigscan_scanner_free(
		 &scanner,
		 NULL );
	}
	return( 0 );
}

/* Tests the error cases of the libsigscan_scanner_add_signature and
 * libsigscan_scanner_scan_start functions
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner_scan_start_errors(
     void )
{
	libcerror_error_t *error            = NULL;
	libsigscan_scan_state_t *scan_state = NULL;
	libsigscan_scanner_t *scanner       = NULL;
	int result                          = 0;

#if defined( HAVE_SIGSCAN_TEST_MEMORY )
	int number_of_malloc_fail_tests     = 4096;
	int stop_test                       = 0;
	int test_number                     = 0;
#endif

	/* Test error cases
	 */
	result = libsigscan_scanner_initialize(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* An unbounded signature should have a pattern of at least 4 bytes
	 */
	result = libsigscan_scanner_add_signature(
	          scanner,
	          "short",
	          5,
	          0,
	          (uint8_t *) "abc",
	          3,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scanner_free(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test add signature when the footer or unbounded scan tree is already set
	 */
	result = libsigscan_scanner_initialize(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	( (libsigscan_internal_scanner_t *) scanner )->footer_scan_tree = (libsigscan_scan_tree_t *) 0x12345678UL;

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "late",
	          4,
	          0,
	          (uint8_t *) "late",
	          4,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	( (libsigscan_internal_scanner_t *) scanner )->footer_scan_tree = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	( (libsigscan_internal_scanner_t *) scanner )->scan_tree = (libsigscan_scan_tree_t *) 0x12345678UL;

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "late",
	          4,
	          0,
	          (uint8_t *) "late",
	          4,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	( (libsigscan_internal_scanner_t *) scanner )->scan_tree = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scanner_free(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

#if defined( HAVE_SIGSCAN_TEST_MEMORY )

	for( test_number = 0;
	     test_number < number_of_malloc_fail_tests;
	     test_number++ )
	{
		result = libsigscan_scanner_initialize(
		          &scanner,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_scanner_add_signature(
		          scanner,
		          "hdr",
		          3,
		          0,
		          (uint8_t *) "HDR1",
		          4,
		          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		/* Test libsigscan_scanner_add_signature with malloc failing
		 * using a pattern that is already present
		 */
		sigscan_test_malloc_attempts_before_fail = test_number;

		result = libsigscan_scanner_add_signature(
		          scanner,
		          "dup",
		          3,
		          0,
		          (uint8_t *) "HDR1",
		          4,
		          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
		          &error );

		if( sigscan_test_malloc_attempts_before_fail != -1 )
		{
			sigscan_test_malloc_attempts_before_fail = -1;

			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 1 );

			SIGSCAN_TEST_ASSERT_IS_NULL(
			 "error",
			 error );

			stop_test = 1;
		}
		else
		{
			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
		result = libsigscan_scanner_free(
		          &scanner,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		/* Stop if there were no more allocations to fail
		 */
		if( stop_test != 0 )
		{
			break;
		}
	}
	stop_test = 0;

	for( test_number = 0;
	     test_number < number_of_malloc_fail_tests;
	     test_number++ )
	{
		result = sigscan_test_scanner_create_with_signatures(
		          &scanner );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		result = libsigscan_scanner_add_signature(
		          scanner,
		          "unbnd",
		          5,
		          0,
		          (uint8_t *) "UNBOUND",
		          7,
		          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_scan_state_initialize(
		          &scan_state,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		/* Test libsigscan_scanner_scan_start with malloc failing
		 */
		sigscan_test_malloc_attempts_before_fail = test_number;

		result = libsigscan_scanner_scan_start(
		          scanner,
		          scan_state,
		          &error );

		if( sigscan_test_malloc_attempts_before_fail != -1 )
		{
			sigscan_test_malloc_attempts_before_fail = -1;

			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 1 );

			SIGSCAN_TEST_ASSERT_IS_NULL(
			 "error",
			 error );

			stop_test = 1;
		}
		else
		{
			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
		result = libsigscan_scan_state_free(
		          &scan_state,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_scanner_free(
		          &scanner,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		/* Stop if there were no more allocations to fail
		 */
		if( stop_test != 0 )
		{
			break;
		}
	}
#endif /* defined( HAVE_SIGSCAN_TEST_MEMORY ) */

	return( 1 );

on_error:
#if defined( HAVE_SIGSCAN_TEST_MEMORY )
	sigscan_test_malloc_attempts_before_fail = -1;

#endif
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( scan_state != NULL )
	{
		libsigscan_scan_state_free(
		 &scan_state,
		 NULL );
	}
	if( scanner != NULL )
	{
		libsigscan_scanner_free(
		 &scanner,
		 NULL );
	}
	return( 0 );
}

/* Tests scanning data with a header range that exceeds the data size or
 * that contains the footer range
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner_header_ranges(
     void )
{
	uint8_t data[ 256 ];

	libbfio_handle_t *file_io_handle    = NULL;
	libcerror_error_t *error            = NULL;
	libsigscan_scan_state_t *scan_state = NULL;
	libsigscan_scanner_t *scanner       = NULL;
	void *memcpy_result                 = NULL;
	void *memset_result                 = NULL;
	int number_of_results               = 0;
	int result                          = 0;
	int test_number                     = 0;

#if defined( HAVE_SIGSCAN_TEST_MEMORY )
	int number_of_malloc_fail_tests     = 4096;
	int stop_test                       = 0;
#endif

	/* Initialize test
	 */
	memset_result = memory_set(
	                 data,
	                 'A',
	                 256 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "memset_result",
	 memset_result );

	memcpy_result = memory_copy(
	                 &( data[ 248 ] ),
	                 "HDR1FTR1",
	                 8 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "memcpy_result",
	 memcpy_result );

	/* Test number 0 has a header signature that extends beyond the data size
	 * test number 1 has a footer signature that is part of the header range
	 */
	for( test_number = 0;
	     test_number < 2;
	     test_number++ )
	{
		result = libsigscan_scanner_initialize(
		          &scanner,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_scanner_add_signature(
		          scanner,
		          "hdr",
		          3,
		          248,
		          (uint8_t *) "HDR1FTR1",
		          8,
		          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		if( test_number == 0 )
		{
			result = libsigscan_scanner_add_signature(
			          scanner,
			          "beyond",
			          6,
			          300,
			          (uint8_t *) "HDR2",
			          4,
			          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
			          &error );

			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 1 );

			SIGSCAN_TEST_ASSERT_IS_NULL(
			 "error",
			 error );

		}
		else
		{
			result = libsigscan_scanner_add_signature(
			          scanner,
			          "ftr",
			          3,
			          4,
			          (uint8_t *) "FTR1",
			          4,
			          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_END,
			          &error );

			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 1 );

			SIGSCAN_TEST_ASSERT_IS_NULL(
			 "error",
			 error );

		}
		result = libbfio_memory_range_initialize(
		          &file_io_handle,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libbfio_memory_range_set(
		          file_io_handle,
		          data,
		          256,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_scan_state_initialize(
		          &scan_state,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_scanner_scan_file_io_handle(
		          scanner,
		          scan_state,
		          file_io_handle,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_scan_state_get_number_of_results(
		          scan_state,
		          &number_of_results,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "number_of_results",
		 number_of_results,
		 test_number + 1 );

		result = libsigscan_scan_state_free(
		          &scan_state,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libbfio_handle_free(
		          &file_io_handle,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_scanner_free(
		          &scanner,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );
	}
#if defined( HAVE_SIGSCAN_TEST_MEMORY )

	for( test_number = 0;
	     test_number < number_of_malloc_fail_tests;
	     test_number++ )
	{
		result = libbfio_memory_range_initialize(
		          &file_io_handle,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libbfio_memory_range_set(
		          file_io_handle,
		          data,
		          256,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_scanner_initialize(
		          &scanner,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_scanner_set_scan_buffer_size(
		          scanner,
		          64,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_scanner_add_signature(
		          scanner,
		          "fill",
		          4,
		          0,
		          (uint8_t *) "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		          64,
		          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_scan_state_initialize(
		          &scan_state,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		/* Test libsigscan_scanner_scan_file_io_handle with malloc failing
		 * when the header range has the size of the scan buffer
		 */
		sigscan_test_malloc_attempts_before_fail = test_number;

		result = libsigscan_scanner_scan_file_io_handle(
		          scanner,
		          scan_state,
		          file_io_handle,
		          &error );

		if( sigscan_test_malloc_attempts_before_fail != -1 )
		{
			sigscan_test_malloc_attempts_before_fail = -1;

			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 1 );

			stop_test = 1;
		}
		else
		{
			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
		result = libsigscan_scan_state_free(
		          &scan_state,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_scanner_free(
		          &scanner,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libbfio_handle_free(
		          &file_io_handle,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		/* Stop if there were no more allocations to fail
		 */
		if( stop_test != 0 )
		{
			break;
		}
	}
#endif /* defined( HAVE_SIGSCAN_TEST_MEMORY ) */

	return( 1 );

on_error:
#if defined( HAVE_SIGSCAN_TEST_MEMORY )
	sigscan_test_malloc_attempts_before_fail = -1;

#endif
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( scan_state != NULL )
	{
		libsigscan_scan_state_free(
		 &scan_state,
		 NULL );
	}
	if( file_io_handle != NULL )
	{
		libbfio_handle_free(
		 &file_io_handle,
		 NULL );
	}
	if( scanner != NULL )
	{
		libsigscan_scanner_free(
		 &scanner,
		 NULL );
	}
	return( 0 );
}

#if defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT )

/* Tests the libsigscan_scanner_free function with a corrupted
 * signatures list
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scanner_free_corrupt_list(
     void )
{
	libcdata_list_element_t *element          = NULL;
	libcdata_list_element_t *orphaned_element = NULL;
	libcerror_error_t *error                  = NULL;
	libsigscan_scanner_t *scanner             = NULL;
	int result                                = 0;

	result = libsigscan_scanner_initialize(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "hdr",
	          3,
	          0,
	          (uint8_t *) "HDR1",
	          4,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_add_signature(
	          scanner,
	          "ftr",
	          3,
	          4,
	          (uint8_t *) "FTR1",
	          4,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_END,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_get_first_element(
	          ( (libsigscan_internal_scanner_t *) scanner )->signatures_list,
	          &element,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sigscan_test_corrupt_list_after_element(
	          element,
	          &orphaned_element,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scanner_free(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = sigscan_test_corrupt_list_free_orphaned_elements(
	          &orphaned_element,
	          (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( orphaned_element != NULL )
	{
		sigscan_test_corrupt_list_free_orphaned_elements(
		 &orphaned_element,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
		 NULL );
	}
	if( scanner != NULL )
	{
		libsigscan_scanner_free(
		 &scanner,
		 NULL );
	}
	return( 0 );
}

#endif /* defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT ) */

/* The main program
 */
#if defined( HAVE_WIDE_SYSTEM_CHARACTER )
int wmain(
     int argc,
     wchar_t * const argv[] )
#else
int main(
     int argc,
     char * const argv[] )
#endif
{
	system_character_t *source    = NULL;
	system_integer_t option       = 0;

#if !defined( __BORLANDC__ ) || ( __BORLANDC__ >= 0x0560 )
	libcerror_error_t *error      = NULL;
	libsigscan_scanner_t *scanner = NULL;
	int result                    = 0;
#endif

	while( ( option = sigscan_test_getopt(
	                   argc,
	                   argv,
	                   _SYSTEM_STRING( "" ) ) ) != (system_integer_t) -1 )
	{
		switch( option )
		{
			case (system_integer_t) '?':
			default:
				fprintf(
				 stderr,
				 "Invalid argument: %" PRIs_SYSTEM ".\n",
				 argv[ optind - 1 ] );

				return( EXIT_FAILURE );
		}
	}
	if( optind < argc )
	{
		source = argv[ optind ];
	}
#if defined( HAVE_DEBUG_OUTPUT ) && defined( SIGSCAN_TEST_SCANNER_VERBOSE )
	libsigscan_notify_set_verbose(
	 1 );
	libsigscan_notify_set_stream(
	 stderr,
	 NULL );
#endif

	SIGSCAN_TEST_RUN(
	 "libsigscan_scanner_initialize",
	 sigscan_test_scanner_initialize );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scanner_free",
	 sigscan_test_scanner_free );

#if !defined( __BORLANDC__ ) || ( __BORLANDC__ >= 0x0560 )

	/* Initialize scanner for tests
	 */
	result = libsigscan_scanner_initialize(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	SIGSCAN_TEST_RUN_WITH_ARGS(
	 "libsigscan_scanner_signal_abort",
	 sigscan_test_scanner_signal_abort,
	 scanner );

	SIGSCAN_TEST_RUN_WITH_ARGS(
	 "libsigscan_scanner_set_scan_buffer_size",
	 sigscan_test_scanner_set_scan_buffer_size,
	 scanner );

	SIGSCAN_TEST_RUN_WITH_ARGS(
	 "libsigscan_scanner_add_signature",
	 sigscan_test_scanner_add_signature,
	 scanner );

	/* Make sure to run the start test before libsigscan_scanner_scan_buffer
	 */
	SIGSCAN_TEST_RUN_WITH_ARGS(
	 "libsigscan_scanner_scan_start",
	 sigscan_test_scanner_scan_start,
	 scanner );

	SIGSCAN_TEST_RUN_WITH_ARGS(
	 "libsigscan_scanner_scan_buffer",
	 sigscan_test_scanner_scan_buffer,
	 scanner );

	/* Make sure to run the stop test after libsigscan_scanner_scan_buffer
	 */
	SIGSCAN_TEST_RUN_WITH_ARGS(
	 "libsigscan_scanner_scan_stop",
	 sigscan_test_scanner_scan_stop,
	 scanner );

	/* Clean up
	 */
	result = libsigscan_scanner_free(
	          &scanner,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scanner",
	 scanner );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	if( source != NULL )
	{
		SIGSCAN_TEST_RUN_WITH_ARGS(
		 "libsigscan_scanner_scan_file",
		 sigscan_test_scanner_scan_file,
		 source );

#if defined( HAVE_WIDE_CHARACTER_TYPE )

		SIGSCAN_TEST_RUN_WITH_ARGS(
		 "libsigscan_scanner_scan_file_wide",
		 sigscan_test_scanner_scan_file_wide,
		 source );

#endif /* defined( HAVE_WIDE_CHARACTER_TYPE ) */

		SIGSCAN_TEST_RUN_WITH_ARGS(
		 "libsigscan_scanner_scan_file_io_handle",
		 sigscan_test_scanner_scan_file_io_handle,
		 source );
	}
#endif /* !defined( __BORLANDC__ ) || ( __BORLANDC__ >= 0x0560 ) */

	SIGSCAN_TEST_RUN(
	 "sigscan_test_scanner1",
	 sigscan_test_scanner1 );

	SIGSCAN_TEST_RUN(
	 "sigscan_test_scanner2",
	 sigscan_test_scanner2 );

	SIGSCAN_TEST_RUN(
	 "sigscan_test_scanner3",
	 sigscan_test_scanner3 );

	SIGSCAN_TEST_RUN(
	 "sigscan_test_scanner4",
	 sigscan_test_scanner4 );

	SIGSCAN_TEST_RUN(
	 "sigscan_test_scanner5",
	 sigscan_test_scanner5 );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scanner header ranges",
	 sigscan_test_scanner_header_ranges );

#if defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT )

	SIGSCAN_TEST_RUN(
	 "libsigscan_scanner_free corrupt list",
	 sigscan_test_scanner_free_corrupt_list );

#endif

	SIGSCAN_TEST_RUN(
	 "libsigscan_scanner_scan_start errors",
	 sigscan_test_scanner_scan_start_errors );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scanner_scan_file_io_handle errors",
	 sigscan_test_scanner_scan_file_io_handle_errors );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scanner_scan_file created file",
	 sigscan_test_scanner_scan_created_file );

	return( EXIT_SUCCESS );

on_error:
#if !defined( __BORLANDC__ ) || ( __BORLANDC__ >= 0x0560 )
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( scanner != NULL )
	{
		libsigscan_scanner_free(
		 &scanner,
		 NULL );
	}
#endif
	return( EXIT_FAILURE );
}

