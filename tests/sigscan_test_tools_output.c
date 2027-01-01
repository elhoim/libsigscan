/*
 * Tools output functions test program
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
#include <narrow_string.h>
#include <system_string.h>
#include <types.h>

#include <stdio.h>

#if defined( HAVE_IO_H ) || defined( WINAPI )
#include <io.h>
#endif

#if defined( HAVE_STDLIB_H ) || defined( WINAPI )
#include <stdlib.h>
#endif

#include "sigscan_test_function_hooks.h"
#include "sigscan_test_libcerror.h"
#include "sigscan_test_macros.h"
#include "sigscan_test_unused.h"

#include "../sigscantools/sigscantools_output.h"

/* Tests the sigscantools_output_initialize function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_tools_output_initialize(
     void )
{
	libcerror_error_t *error = NULL;
	int result               = 0;

#if defined( SIGSCAN_TEST_FUNCTION_HOOKS )
	int test_number          = 0;
#endif

	/* Test regular cases
	 */
	result = sigscantools_output_initialize(
	          _IONBF,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sigscantools_output_initialize(
	          _IOLBF,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sigscantools_output_initialize(
	          _IOFBF,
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
	result = sigscantools_output_initialize(
	          -1,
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

#if defined( SIGSCAN_TEST_FUNCTION_HOOKS )
	for( test_number = 0;
	     test_number < 2;
	     test_number++ )
	{
		sigscan_test_setvbuf_attempts_before_fail = test_number;

		result = sigscantools_output_initialize(
		          _IONBF,
		          &error );

		if( sigscan_test_setvbuf_attempts_before_fail != -1 )
		{
			sigscan_test_setvbuf_attempts_before_fail = -1;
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
#endif /* defined( SIGSCAN_TEST_FUNCTION_HOOKS ) */

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	return( 0 );
}

/* Tests the sigscanoutput_copyright_fprint function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_tools_output_copyright_fprint(
     void )
{
	char buffer[ 512 ];

	FILE *file_stream = NULL;
	size_t read_count = 0;
	int result        = 0;

	/* Test error cases
	 * The function should return without printing anything
	 */
	sigscanoutput_copyright_fprint(
	 NULL );

	/* Test printing the copyright information
	 */
	file_stream = file_stream_open(
	               _SYSTEM_STRING( "sigscan_test_tools_output.log" ),
	               FILE_STREAM_OPEN_WRITE );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "file_stream",
	 file_stream );

	sigscanoutput_copyright_fprint(
	 file_stream );

	result = file_stream_close(
	          file_stream );

	file_stream = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	file_stream = file_stream_open(
	               _SYSTEM_STRING( "sigscan_test_tools_output.log" ),
	               FILE_STREAM_OPEN_READ );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "file_stream",
	 file_stream );

	read_count = file_stream_read(
	              file_stream,
	              buffer,
	              sizeof( buffer ) );

	SIGSCAN_TEST_ASSERT_GREATER_THAN_INT(
	 "read_count",
	 (int) read_count,
	 0 );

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

/* Tests the sigscanoutput_version_fprint and sigscanoutput_version_detailed_fprint functions
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_tools_output_version_fprint(
     void )
{
	char buffer[ 512 ];

	FILE *file_stream  = NULL;
	size_t read_count  = 0;
	int compare_result = 0;
	int result         = 0;

	/* Test error cases
	 * The functions should return without printing anything
	 */
	sigscanoutput_version_fprint(
	 NULL,
	 "sigscantest" );

	sigscanoutput_version_fprint(
	 stdout,
	 NULL );

	sigscanoutput_version_detailed_fprint(
	 NULL,
	 "sigscantest" );

	sigscanoutput_version_detailed_fprint(
	 stdout,
	 NULL );

	/* Test printing the version information
	 */
	file_stream = file_stream_open(
	               _SYSTEM_STRING( "sigscan_test_tools_output.log" ),
	               FILE_STREAM_OPEN_WRITE );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "file_stream",
	 file_stream );

	sigscanoutput_version_fprint(
	 file_stream,
	 "sigscantest" );

	result = file_stream_close(
	          file_stream );

	file_stream = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	file_stream = file_stream_open(
	               _SYSTEM_STRING( "sigscan_test_tools_output.log" ),
	               FILE_STREAM_OPEN_READ );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "file_stream",
	 file_stream );

	read_count = file_stream_read(
	              file_stream,
	              buffer,
	              sizeof( buffer ) );

	SIGSCAN_TEST_ASSERT_GREATER_THAN_INT(
	 "read_count",
	 (int) read_count,
	 0 );

	compare_result = narrow_string_compare(
	                  buffer,
	                  "sigscantest",
	                  11 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "compare_result",
	 compare_result,
	 0 );

	result = file_stream_close(
	          file_stream );

	file_stream = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	/* Test printing the detailed version information
	 */
	file_stream = file_stream_open(
	               _SYSTEM_STRING( "sigscan_test_tools_output.log" ),
	               FILE_STREAM_OPEN_WRITE );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "file_stream",
	 file_stream );

	sigscanoutput_version_detailed_fprint(
	 file_stream,
	 "sigscantest" );

	result = file_stream_close(
	          file_stream );

	file_stream = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	file_stream = file_stream_open(
	               _SYSTEM_STRING( "sigscan_test_tools_output.log" ),
	               FILE_STREAM_OPEN_READ );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "file_stream",
	 file_stream );

	read_count = file_stream_read(
	              file_stream,
	              buffer,
	              sizeof( buffer ) );

	SIGSCAN_TEST_ASSERT_GREATER_THAN_INT(
	 "read_count",
	 (int) read_count,
	 0 );

	compare_result = narrow_string_compare(
	                  buffer,
	                  "sigscantest",
	                  11 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "compare_result",
	 compare_result,
	 0 );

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
	 "sigscantools_output_initialize",
	 sigscan_test_tools_output_initialize );

	SIGSCAN_TEST_RUN(
	 "sigscanoutput_copyright_fprint",
	 sigscan_test_tools_output_copyright_fprint );

	SIGSCAN_TEST_RUN(
	 "sigscanoutput_version_fprint",
	 sigscan_test_tools_output_version_fprint );

	return( EXIT_SUCCESS );

on_error:
	return( EXIT_FAILURE );
}
