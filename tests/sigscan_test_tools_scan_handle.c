/*
 * Tools scan_handle type test program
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

#if defined( HAVE_STDLIB_H ) || defined( WINAPI )
#include <stdlib.h>
#endif

#include "sigscan_test_corrupt_list.h"
#include "sigscan_test_function_hooks.h"
#include "sigscan_test_libcdata.h"
#include "sigscan_test_libcerror.h"
#include "sigscan_test_libsigscan.h"
#include "sigscan_test_macros.h"
#include "sigscan_test_memory.h"
#include "sigscan_test_unused.h"

#include "../libsigscan/libsigscan_scanner.h"
#include "../libsigscan/libsigscan_signature.h"
#include "../sigscantools/scan_handle.h"

/* Writes data to a temporary test file
 * Returns 1 if successful or 0 if not
 */
static int sigscan_test_tools_scan_handle_write_file(
            const system_character_t *filename,
            const void *data,
            size_t data_size )
{
	FILE *file_stream  = NULL;
	size_t write_count = 0;
	int result         = 0;

	file_stream = file_stream_open(
	               filename,
	               FILE_STREAM_OPEN_WRITE );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "file_stream",
	 file_stream );

	write_count = file_stream_write(
	               file_stream,
	               data,
	               data_size );

	SIGSCAN_TEST_ASSERT_EQUAL_SIZE(
	 "write_count",
	 write_count,
	 data_size );

	result = file_stream_close(
	          file_stream );

	file_stream = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	return( 1 );

on_error:
	if( file_stream != NULL )
	{
		file_stream_close(
		 file_stream );
	}
	return( 0 );
}

/* Tests the scan_handle_initialize function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_tools_scan_handle_initialize(
     void )
{
	libcerror_error_t *error        = NULL;
	scan_handle_t *scan_handle      = NULL;
	int result                      = 0;

#if defined( HAVE_SIGSCAN_TEST_MEMORY )
	int number_of_malloc_fail_tests = 2;
	int number_of_memset_fail_tests = 1;
	int test_number                 = 0;
#endif

	/* Test regular cases
	 */
	result = scan_handle_initialize(
	          &scan_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_handle",
	 scan_handle );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = scan_handle_free(
	          &scan_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_handle",
	 scan_handle );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = scan_handle_initialize(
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

	scan_handle = (scan_handle_t *) 0x12345678UL;

	result = scan_handle_initialize(
	          &scan_handle,
	          &error );

	scan_handle = NULL;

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
		/* Test scan_handle_initialize with malloc failing
		 */
		sigscan_test_malloc_attempts_before_fail = test_number;

		result = scan_handle_initialize(
		          &scan_handle,
		          &error );

		if( sigscan_test_malloc_attempts_before_fail != -1 )
		{
			sigscan_test_malloc_attempts_before_fail = -1;

			if( scan_handle != NULL )
			{
				scan_handle_free(
				 &scan_handle,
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
			 "scan_handle",
			 scan_handle );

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
		/* Test scan_handle_initialize with memset failing
		 */
		sigscan_test_memset_attempts_before_fail = test_number;

		result = scan_handle_initialize(
		          &scan_handle,
		          &error );

		if( sigscan_test_memset_attempts_before_fail != -1 )
		{
			sigscan_test_memset_attempts_before_fail = -1;

			if( scan_handle != NULL )
			{
				scan_handle_free(
				 &scan_handle,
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
			 "scan_handle",
			 scan_handle );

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
	if( scan_handle != NULL )
	{
		scan_handle_free(
		 &scan_handle,
		 NULL );
	}
	return( 0 );
}

/* Tests the scan_handle_free function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_tools_scan_handle_free(
     void )
{
	libcerror_error_t *error   = NULL;
	scan_handle_t *scan_handle = NULL;
	int result                 = 0;

	/* Test regular cases
	 */
	result = scan_handle_free(
	          &scan_handle,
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
	result = scan_handle_free(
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

/* Tests the scan_handle_signal_abort function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_tools_scan_handle_signal_abort(
     void )
{
	libcerror_error_t *error   = NULL;
	scan_handle_t *scan_handle = NULL;
	int result                 = 0;

	/* Initialize test
	 */
	result = scan_handle_initialize(
	          &scan_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_handle",
	 scan_handle );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = scan_handle_signal_abort(
	          scan_handle,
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
	result = scan_handle_signal_abort(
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
	result = scan_handle_free(
	          &scan_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_handle",
	 scan_handle );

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
	if( scan_handle != NULL )
	{
		scan_handle_free(
		 &scan_handle,
		 NULL );
	}
	return( 0 );
}

/* Tests the scan_handle_copy_string_to_offset function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_tools_scan_handle_copy_string_to_offset(
     void )
{
	libcerror_error_t *error = NULL;
	off64_t offset           = 0;
	int result               = 0;

	/* Test regular cases
	 */
	result = scan_handle_copy_string_to_offset(
	          (uint8_t *) "1234",
	          5,
	          &offset,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT64(
	 "offset",
	 offset,
	 (int64_t) 1234 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = scan_handle_copy_string_to_offset(
	          (uint8_t *) "+256",
	          5,
	          &offset,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT64(
	 "offset",
	 offset,
	 (int64_t) 256 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = scan_handle_copy_string_to_offset(
	          (uint8_t *) "-512",
	          5,
	          &offset,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT64(
	 "offset",
	 offset,
	 (int64_t) -512 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = scan_handle_copy_string_to_offset(
	          NULL,
	          5,
	          &offset,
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

	result = scan_handle_copy_string_to_offset(
	          (uint8_t *) "1234",
	          (size_t) SSIZE_MAX + 1,
	          &offset,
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

	result = scan_handle_copy_string_to_offset(
	          (uint8_t *) "1234",
	          5,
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

	result = scan_handle_copy_string_to_offset(
	          (uint8_t *) "0000000000000000000001",
	          23,
	          &offset,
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

	result = scan_handle_copy_string_to_offset(
	          (uint8_t *) "1234567890123456789012",
	          23,
	          &offset,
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

	result = scan_handle_copy_string_to_offset(
	          (uint8_t *) "12x4",
	          5,
	          &offset,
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

static const uint8_t sigscan_test_tools_scan_handle_expected_pattern[ 13 ] = {
	'A', '\\', '\a', '\b', '\f', '\n', '\r', '\t', '\v',
	0x09, 0xaf, 0xAF, 0x00 };

static const char *sigscan_test_tools_scan_handle_valid_config =
	"# Comment line\n"
	"\n"
	"\r\n"
	"sig_start\t0\tHEADER\n"
	"sig_plus\t+4\tER\n"
	"sig_end\t-8\tFOOTER\\x21\n"
	"sig_unbnd\t\tMID\\x31\n"
	"SIG_UPPER_9\t0\tHEADER\n"
	"\n";

static const char *sigscan_test_tools_scan_handle_invalid_configs[ 5 ] = {
	"onlyident\n\n",
	"ident   \n\n",
	"ident +\n\n",
	"ident 0 \\q\n\n",
	"ident 9999999999999999999999 pattern\n\n"
};

/* Tests the scan_handle_copy_string_to_pattern function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_tools_scan_handle_copy_string_to_pattern(
     void )
{
	libcerror_error_t *error = NULL;
	uint8_t *pattern         = NULL;
	size_t pattern_size      = 0;
	int compare_result       = 0;
	int result               = 0;

	/* Test regular cases with all escape sequences and hex digits
	 */
	result = scan_handle_copy_string_to_pattern(
	          (uint8_t *) "A\\\\\\a\\b\\f\\n\\r\\t\\v\\x09\\xaf\\xAF\\x00",
	          34,
	          &pattern,
	          &pattern_size,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "pattern",
	 pattern );

	SIGSCAN_TEST_ASSERT_EQUAL_SIZE(
	 "pattern_size",
	 pattern_size,
	 (size_t) 13 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	compare_result = memory_compare(
	                  pattern,
	                  sigscan_test_tools_scan_handle_expected_pattern,
	                  13 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "compare_result",
	 compare_result,
	 0 );

	memory_free(
	 pattern );

	pattern = NULL;

	/* Test invalid hex digits in \x escape (keeps '\' and advances)
	 */
	result = scan_handle_copy_string_to_pattern(
	          (uint8_t *) "\\xZZ\\x0Z",
	          9,
	          &pattern,
	          &pattern_size,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "pattern",
	 pattern );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	memory_free(
	 pattern );

	pattern = NULL;

	/* Test error cases
	 */
	result = scan_handle_copy_string_to_pattern(
	          NULL,
	          5,
	          &pattern,
	          &pattern_size,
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

	result = scan_handle_copy_string_to_pattern(
	          (uint8_t *) "test",
	          5,
	          NULL,
	          &pattern_size,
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

	pattern = (uint8_t *) 0x12345678UL;

	result = scan_handle_copy_string_to_pattern(
	          (uint8_t *) "test",
	          5,
	          &pattern,
	          &pattern_size,
	          &error );

	pattern = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = scan_handle_copy_string_to_pattern(
	          (uint8_t *) "test",
	          5,
	          &pattern,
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

	/* Test truncated \x escape
	 */
	result = scan_handle_copy_string_to_pattern(
	          (uint8_t *) "\\x",
	          3,
	          &pattern,
	          &pattern_size,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "pattern",
	 pattern );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Test unsupported escape sequence
	 */
	result = scan_handle_copy_string_to_pattern(
	          (uint8_t *) "\\q",
	          3,
	          &pattern,
	          &pattern_size,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "pattern",
	 pattern );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

#if defined( HAVE_SIGSCAN_TEST_MEMORY )

	/* Test scan_handle_copy_string_to_pattern with malloc failing
	 */
	sigscan_test_malloc_attempts_before_fail = 0;

	result = scan_handle_copy_string_to_pattern(
	          (uint8_t *) "test",
	          5,
	          &pattern,
	          &pattern_size,
	          &error );

	if( sigscan_test_malloc_attempts_before_fail != -1 )
	{
		sigscan_test_malloc_attempts_before_fail = -1;

		if( pattern != NULL )
		{
			memory_free(
			 pattern );

			pattern = NULL;
		}
	}
	else
	{
		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "pattern",
		 pattern );

		SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
#endif /* defined( HAVE_SIGSCAN_TEST_MEMORY ) */

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( pattern != NULL )
	{
		memory_free(
		 pattern );
	}
	return( 0 );
}

/* Tests the scan_handle_read_signature_definitions, scan_handle_scan_input,
 * and scan_handle_scan_results_fprint functions
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_tools_scan_handle_read_and_scan(
     void )
{
	uint8_t input_data[ 64 ];

	FILE *output_stream                 = NULL;
	libcerror_error_t *error            = NULL;
	libsigscan_scan_state_t *scan_state = NULL;
	scan_handle_t *scan_handle          = NULL;
	void *memcpy_result                 = NULL;
	void *memset_result                 = NULL;
	size_t config_length                = 0;
	int config_index                    = 0;
	int result                          = 0;

	/* Initialize scan_handle and scan_state
	 */
	result = scan_handle_initialize(
	          &scan_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	output_stream = file_stream_open(
	                 _SYSTEM_STRING( "sigscan_test_tools_scan_handle.log" ),
	                 FILE_STREAM_OPEN_WRITE );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "output_stream",
	 output_stream );

	scan_handle->notify_stream = output_stream;

	/* Write valid config file and read it
	 */
	config_length = narrow_string_length(
	                 sigscan_test_tools_scan_handle_valid_config );

	result = sigscan_test_tools_scan_handle_write_file(
	          _SYSTEM_STRING( "sigscan_test_tools_scan_handle.conf" ),
	          sigscan_test_tools_scan_handle_valid_config,
	          config_length );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = scan_handle_read_signature_definitions(
	          scan_handle,
	          _SYSTEM_STRING( "sigscan_test_tools_scan_handle.conf" ),
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Write sample input file matching header, footer, and unbounded signatures
	 */
	memset_result = memory_set(
	                 input_data,
	                 'A',
	                 sizeof( input_data ) );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "memset_result",
	 memset_result );

	memcpy_result = memory_copy(
	                 input_data,
	                 "HEADER",
	                 6 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "memcpy_result",
	 memcpy_result );

	memcpy_result = memory_copy(
	                 &( input_data[ 24 ] ),
	                 "MID1",
	                 4 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "memcpy_result",
	 memcpy_result );

	memcpy_result = memory_copy(
	                 &( input_data[ 56 ] ),
	                 "FOOTER!",
	                 7 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "memcpy_result",
	 memcpy_result );

	result = sigscan_test_tools_scan_handle_write_file(
	          _SYSTEM_STRING( "sigscan_test_tools_scan_handle.bin" ),
	          input_data,
	          sizeof( input_data ) );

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

	/* Test printing 0 results before scanning
	 */
	result = scan_handle_scan_results_fprint(
	          scan_handle,
	          scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test scanning input file and printing results
	 */
	result = scan_handle_scan_input(
	          scan_handle,
	          scan_state,
	          _SYSTEM_STRING( "sigscan_test_tools_scan_handle.bin" ),
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

#if defined( HAVE_SIGSCAN_TEST_MEMORY )

	/* Test scan_handle_scan_results_fprint with malloc failing for identifier
	 */
	sigscan_test_malloc_attempts_before_fail = 1;

	result = scan_handle_scan_results_fprint(
	          scan_handle,
	          scan_state,
	          &error );

	if( sigscan_test_malloc_attempts_before_fail != -1 )
	{
		sigscan_test_malloc_attempts_before_fail = -1;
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
#endif /* defined( HAVE_SIGSCAN_TEST_MEMORY ) */

	/* Test error cases on scan_handle_scan_input and scan_handle_scan_results_fprint
	 */
	result = scan_handle_scan_input(
	          NULL,
	          scan_state,
	          _SYSTEM_STRING( "sigscan_test_tools_scan_handle.bin" ),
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

	result = scan_handle_scan_input(
	          scan_handle,
	          scan_state,
	          _SYSTEM_STRING( "sigscan_test_nonexistent_input.bin" ),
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

	result = scan_handle_scan_results_fprint(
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

	result = scan_handle_scan_results_fprint(
	          scan_handle,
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

	/* Test error cases on scan_handle_read_signature_definitions
	 */
	result = scan_handle_read_signature_definitions(
	          NULL,
	          _SYSTEM_STRING( "sigscan_test_tools_scan_handle.conf" ),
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

	result = scan_handle_read_signature_definitions(
	          scan_handle,
	          _SYSTEM_STRING( "sigscan_test_nonexistent.conf" ),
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

	for( config_index = 0;
	     config_index < 5;
	     config_index++ )
	{
		config_length = narrow_string_length(
		                 sigscan_test_tools_scan_handle_invalid_configs[ config_index ] );

		result = sigscan_test_tools_scan_handle_write_file(
		          _SYSTEM_STRING( "sigscan_test_tools_scan_handle.conf" ),
		          sigscan_test_tools_scan_handle_invalid_configs[ config_index ],
		          config_length );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		result = scan_handle_read_signature_definitions(
		          scan_handle,
		          _SYSTEM_STRING( "sigscan_test_tools_scan_handle.conf" ),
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
	}
#if defined( HAVE_SIGSCAN_TEST_MEMORY )

	/* Test scan_handle_read_signature_definitions with malloc failing
	 */
	sigscan_test_malloc_attempts_before_fail = 0;

	result = scan_handle_read_signature_definitions(
	          scan_handle,
	          _SYSTEM_STRING( "sigscan_test_tools_scan_handle.conf" ),
	          &error );

	if( sigscan_test_malloc_attempts_before_fail != -1 )
	{
		sigscan_test_malloc_attempts_before_fail = -1;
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
#endif /* defined( HAVE_SIGSCAN_TEST_MEMORY ) */

	/* Clean up
	 */
	result = libsigscan_scan_state_free(
	          &scan_state,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	scan_handle->notify_stream = stdout;

	result = file_stream_close(
	          output_stream );

	output_stream = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	result = scan_handle_free(
	          &scan_handle,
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
	if( scan_handle != NULL )
	{
		scan_handle->notify_stream = stdout;

		scan_handle_free(
		 &scan_handle,
		 NULL );
	}
	if( output_stream != NULL )
	{
		file_stream_close(
		 output_stream );
	}
	return( 0 );
}

/* Creates a scan handle with a header signature
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_tools_scan_handle_create_with_signature(
     scan_handle_t **scan_handle_reference,
     FILE *notify_stream )
{
	libcerror_error_t *error   = NULL;
	scan_handle_t *scan_handle = NULL;
	int result                 = 0;

	result = scan_handle_initialize(
	          &scan_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	scan_handle->notify_stream = notify_stream;

	result = libsigscan_scanner_add_signature(
	          scan_handle->scanner,
	          "test",
	          4,
	          0,
	          (uint8_t *) "HEADER",
	          6,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	*scan_handle_reference = scan_handle;

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( scan_handle != NULL )
	{
		scan_handle_free(
		 &scan_handle,
		 NULL );
	}
	return( 0 );
}

/* Tests the scan_handle functions with memory allocations failing
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_tools_scan_handle_memory_errors(
     void )
{
	FILE *output_stream                 = NULL;
	libcerror_error_t *error            = NULL;
	libsigscan_scan_state_t *scan_state = NULL;
	scan_handle_t *scan_handle          = NULL;
	int result                          = 0;

#if defined( HAVE_SIGSCAN_TEST_MEMORY )
	int number_of_malloc_fail_tests      = 4096;
	int number_of_read_malloc_fail_tests = 8;
	int stop_test                        = 0;
	int test_number                      = 0;
#endif

	/* Initialize test
	 */
	result = sigscan_test_tools_scan_handle_write_file(
	          _SYSTEM_STRING( "sigscan_test_tools_scan_handle.conf" ),
	          "test\t0\tHEADER\n\n",
	          15 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = sigscan_test_tools_scan_handle_write_file(
	          _SYSTEM_STRING( "sigscan_test_tools_scan_handle.bin" ),
	          "HEADER",
	          6 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	output_stream = file_stream_open(
	                 _SYSTEM_STRING( "sigscan_test_tools_scan_handle.log" ),
	                 FILE_STREAM_OPEN_WRITE );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "output_stream",
	 output_stream );

#if defined( HAVE_SIGSCAN_TEST_MEMORY )

	/* Prevent the output stream from allocating a buffer while printing
	 */
	result = setvbuf(
	          output_stream,
	          NULL,
	          _IONBF,
	          0 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	for( test_number = 0;
	     test_number < number_of_read_malloc_fail_tests;
	     test_number++ )
	{
		result = scan_handle_initialize(
		          &scan_handle,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		scan_handle->notify_stream = output_stream;

		/* Test scan_handle_read_signature_definitions with malloc failing
		 */
		sigscan_test_malloc_attempts_before_fail = test_number;

		result = scan_handle_read_signature_definitions(
		          scan_handle,
		          _SYSTEM_STRING( "sigscan_test_tools_scan_handle.conf" ),
		          &error );

		sigscan_test_malloc_attempts_before_fail = -1;

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );

		result = scan_handle_free(
		          &scan_handle,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );
	}
	for( test_number = 0;
	     ( test_number < number_of_malloc_fail_tests ) && ( stop_test == 0 );
	     test_number++ )
	{
		result = sigscan_test_tools_scan_handle_create_with_signature(
		          &scan_handle,
		          output_stream );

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

		/* Test scan_handle_scan_input with malloc failing
		 */
		sigscan_test_malloc_attempts_before_fail = test_number;

		result = scan_handle_scan_input(
		          scan_handle,
		          scan_state,
		          _SYSTEM_STRING( "sigscan_test_tools_scan_handle.bin" ),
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

		result = scan_handle_free(
		          &scan_handle,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );
	}
	stop_test = 0;

	for( test_number = 0;
	     ( test_number < number_of_malloc_fail_tests ) && ( stop_test == 0 );
	     test_number++ )
	{
		result = sigscan_test_tools_scan_handle_create_with_signature(
		          &scan_handle,
		          output_stream );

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

		result = scan_handle_scan_input(
		          scan_handle,
		          scan_state,
		          _SYSTEM_STRING( "sigscan_test_tools_scan_handle.bin" ),
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		/* Test scan_handle_scan_results_fprint with malloc failing
		 */
		sigscan_test_malloc_attempts_before_fail = test_number;

		result = scan_handle_scan_results_fprint(
		          scan_handle,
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

		result = scan_handle_free(
		          &scan_handle,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );
	}
#endif /* defined( HAVE_SIGSCAN_TEST_MEMORY ) */

	result = file_stream_close(
	          output_stream );

	output_stream = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	return( 1 );

on_error:
#if defined( HAVE_SIGSCAN_TEST_MEMORY )
	sigscan_test_malloc_attempts_before_fail = -1;

#endif
	if( output_stream != NULL )
	{
		file_stream_close(
		 output_stream );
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
	if( scan_handle != NULL )
	{
		scan_handle_free(
		 &scan_handle,
		 NULL );
	}
	return( 0 );
}

/* Tests the scan_handle functions with read and memcpy failing
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_tools_scan_handle_function_errors(
     void )
{
	FILE *output_stream                 = NULL;
	libcerror_error_t *error            = NULL;
	libsigscan_scan_state_t *scan_state = NULL;
	scan_handle_t *scan_handle          = NULL;
	int result                          = 0;

#if defined( HAVE_SIGSCAN_TEST_MEMORY ) && defined( OPTIMIZATION_DISABLED )
	int number_of_memcpy_fail_tests     = 16;
	int test_number                     = 0;
#endif

	/* Initialize test
	 */
	result = sigscan_test_tools_scan_handle_write_file(
	          _SYSTEM_STRING( "sigscan_test_tools_scan_handle.conf" ),
	          "test\t0\tHEADER\n\n",
	          15 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = sigscan_test_tools_scan_handle_write_file(
	          _SYSTEM_STRING( "sigscan_test_tools_scan_handle.bin" ),
	          "HEADER",
	          6 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = scan_handle_initialize(
	          &scan_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

#if defined( SIGSCAN_TEST_FUNCTION_HOOKS ) && defined( HAVE_UNISTD_H )

	/* Test scan_handle_read_signature_definitions with read failing
	 */
	sigscan_test_read_attempts_before_fail = 0;

	result = scan_handle_read_signature_definitions(
	          scan_handle,
	          _SYSTEM_STRING( "sigscan_test_tools_scan_handle.conf" ),
	          &error );

	if( sigscan_test_read_attempts_before_fail != -1 )
	{
		sigscan_test_read_attempts_before_fail = -1;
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
#endif /* defined( SIGSCAN_TEST_FUNCTION_HOOKS ) && defined( HAVE_UNISTD_H ) */

	result = scan_handle_free(
	          &scan_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

#if defined( HAVE_SIGSCAN_TEST_MEMORY ) && defined( OPTIMIZATION_DISABLED )

	output_stream = file_stream_open(
	                 _SYSTEM_STRING( "sigscan_test_tools_scan_handle.log" ),
	                 FILE_STREAM_OPEN_WRITE );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "output_stream",
	 output_stream );

	result = sigscan_test_tools_scan_handle_create_with_signature(
	          &scan_handle,
	          output_stream );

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

	result = scan_handle_scan_input(
	          scan_handle,
	          scan_state,
	          _SYSTEM_STRING( "sigscan_test_tools_scan_handle.bin" ),
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	for( test_number = 0;
	     test_number < number_of_memcpy_fail_tests;
	     test_number++ )
	{
		/* Test scan_handle_scan_results_fprint with memcpy failing
		 */
		sigscan_test_memcpy_attempts_before_fail = test_number;

		result = scan_handle_scan_results_fprint(
		          scan_handle,
		          scan_state,
		          &error );

		if( sigscan_test_memcpy_attempts_before_fail != -1 )
		{
			sigscan_test_memcpy_attempts_before_fail = -1;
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

	result = scan_handle_free(
	          &scan_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = file_stream_close(
	          output_stream );

	output_stream = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

#endif /* defined( HAVE_SIGSCAN_TEST_MEMORY ) && defined( OPTIMIZATION_DISABLED ) */

	return( 1 );

on_error:
#if defined( SIGSCAN_TEST_FUNCTION_HOOKS ) && defined( HAVE_UNISTD_H )
	sigscan_test_read_attempts_before_fail = -1;

#endif
#if defined( HAVE_SIGSCAN_TEST_MEMORY ) && defined( OPTIMIZATION_DISABLED )
	sigscan_test_memcpy_attempts_before_fail = -1;

#endif
	if( output_stream != NULL )
	{
		file_stream_close(
		 output_stream );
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
	if( scan_handle != NULL )
	{
		scan_handle_free(
		 &scan_handle,
		 NULL );
	}
	return( 0 );
}

#if defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT )

/* Tests the scan_handle functions with a scanner that contains corrupted lists
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_tools_scan_handle_corrupt_lists(
     void )
{
	FILE *output_stream                             = NULL;
	libcdata_list_element_t *element                = NULL;
	libcdata_list_element_t *orphaned_element       = NULL;
	libcdata_list_element_t *previous_element       = NULL;
	libcerror_error_t *error                        = NULL;
	libsigscan_internal_scanner_t *internal_scanner = NULL;
	libsigscan_scan_state_t *scan_state             = NULL;
	libsigscan_signature_t *signature               = NULL;
	scan_handle_t *scan_handle                      = NULL;
	int result                                      = 0;

	/* Initialize test
	 */
	result = sigscan_test_tools_scan_handle_write_file(
	          _SYSTEM_STRING( "sigscan_test_tools_scan_handle.bin" ),
	          "HEADER",
	          6 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	output_stream = file_stream_open(
	                 _SYSTEM_STRING( "sigscan_test_tools_scan_handle.log" ),
	                 FILE_STREAM_OPEN_WRITE );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "output_stream",
	 output_stream );

	result = scan_handle_initialize(
	          &scan_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	scan_handle->notify_stream = output_stream;

	/* A pattern with 3 identifiers, and a second pattern so that the
	 * signatures list can be corrupted
	 */
	result = libsigscan_scanner_add_signature(
	          scan_handle->scanner,
	          "one",
	          3,
	          0,
	          (uint8_t *) "HEAD",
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
	          scan_handle->scanner,
	          "two",
	          3,
	          0,
	          (uint8_t *) "HEAD",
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
	          scan_handle->scanner,
	          "six",
	          3,
	          0,
	          (uint8_t *) "HEAD",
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
	          scan_handle->scanner,
	          "ten",
	          3,
	          0,
	          (uint8_t *) "TAIL",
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

	result = scan_handle_scan_input(
	          scan_handle,
	          scan_state,
	          _SYSTEM_STRING( "sigscan_test_tools_scan_handle.bin" ),
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	internal_scanner = (libsigscan_internal_scanner_t *) scan_handle->scanner;

	/* Test printing a result of which the identifier cannot be retrieved
	 */
	result = libcdata_list_get_value_by_index(
	          internal_scanner->signatures_list,
	          0,
	          (intptr_t **) &signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_get_element_by_index(
	          signature->identifiers_list,
	          2,
	          &element,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_element_get_previous_element(
	          element,
	          &previous_element,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_element_set_previous_element(
	          element,
	          NULL,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = scan_handle_scan_results_fprint(
	          scan_handle,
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

	result = libcdata_list_element_set_previous_element(
	          element,
	          previous_element,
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
	 "error",
	 error );

	/* Test freeing a scan handle of which the scanner cannot be freed
	 */
	result = libcdata_list_get_first_element(
	          internal_scanner->signatures_list,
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

	result = scan_handle_free(
	          &scan_handle,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_handle",
	 scan_handle );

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

	result = file_stream_close(
	          output_stream );

	output_stream = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	return( 1 );

on_error:
	if( output_stream != NULL )
	{
		file_stream_close(
		 output_stream );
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
	if( orphaned_element != NULL )
	{
		sigscan_test_corrupt_list_free_orphaned_elements(
		 &orphaned_element,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
		 NULL );
	}
	if( scan_handle != NULL )
	{
		scan_handle_free(
		 &scan_handle,
		 NULL );
	}
	return( 0 );
}

#endif /* defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT ) */

/* The main program
 */
#if defined( HAVE_WIDE_SYSTEM_CHARACTER )
int wmain(
     int argc SIGSCAN_TEST_ATTRIBUTE_UNUSED,
     wchar_t * const argv[] SIGSCAN_TEST_ATTRIBUTE_UNUSED )
#else
int main(
     int argc SIGSCAN_TEST_ATTRIBUTE_UNUSED,
     char * const argv[] SIGSCAN_TEST_ATTRIBUTE_UNUSED )
#endif
{
	SIGSCAN_TEST_UNREFERENCED_PARAMETER( argc )
	SIGSCAN_TEST_UNREFERENCED_PARAMETER( argv )

	SIGSCAN_TEST_RUN(
	 "scan_handle_initialize",
	 sigscan_test_tools_scan_handle_initialize );

	SIGSCAN_TEST_RUN(
	 "scan_handle_free",
	 sigscan_test_tools_scan_handle_free );

	SIGSCAN_TEST_RUN(
	 "scan_handle_signal_abort",
	 sigscan_test_tools_scan_handle_signal_abort );

	SIGSCAN_TEST_RUN(
	 "scan_handle_copy_string_to_offset",
	 sigscan_test_tools_scan_handle_copy_string_to_offset );

	SIGSCAN_TEST_RUN(
	 "scan_handle_copy_string_to_pattern",
	 sigscan_test_tools_scan_handle_copy_string_to_pattern );

	SIGSCAN_TEST_RUN(
	 "scan_handle_read_and_scan",
	 sigscan_test_tools_scan_handle_read_and_scan );

	SIGSCAN_TEST_RUN(
	 "scan_handle memory errors",
	 sigscan_test_tools_scan_handle_memory_errors );

	SIGSCAN_TEST_RUN(
	 "scan_handle function errors",
	 sigscan_test_tools_scan_handle_function_errors );

#if defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT )

	SIGSCAN_TEST_RUN(
	 "scan_handle corrupt lists",
	 sigscan_test_tools_scan_handle_corrupt_lists );

#endif

	return( EXIT_SUCCESS );

on_error:
	return( EXIT_FAILURE );
}
