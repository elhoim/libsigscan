/*
 * Tools getopt functions test program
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

#include "sigscan_test_macros.h"
#include "sigscan_test_unused.h"

#include "../sigscantools/sigscantools_getopt.h"

/* The test options used by the tests
 */
static const sigscantools_option_t sigscan_test_tools_getopt_options[] =
{
	{ 'c', "path", "The configuration file path" },
	{ 'h', NULL, "Print the usage information" },
	{ 0, "source", "The source file" },
	{ 'v', NULL, NULL }
};

/* Long test options list to trigger usage line wrapping
 */
static const sigscantools_option_t sigscan_test_tools_getopt_long_options[] =
{
	{ 'a', "argument_one_long_name", "First option with a long argument name" },
	{ 'b', "argument_two_long_name", "Second option with a long argument name" },
	{ 'c', "argument_three_long_name", "Third option with a long argument name" },
	{ 'd', "argument_four_long_name", "Fourth option with a long argument name" },
	{ 'h', NULL, "Shows this help" },
	{ 'v', NULL, "Verbose output" },
	{ 'V', NULL, "Print version" },
	{ 0, "source_file_argument", "The source image file" }
};

/* Tests the sigscantools_getopt_get_options_string function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_tools_getopt_get_options_string(
     void )
{
	system_character_t options_string[ 16 ];

	size_t options_string_length = 0;
	int compare_result           = 0;
	int result                   = 0;

	/* Test regular cases
	 */
	result = sigscantools_getopt_get_options_string(
	          sigscan_test_tools_getopt_options,
	          4,
	          options_string,
	          16 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	options_string_length = system_string_length(
	                         options_string );

	SIGSCAN_TEST_ASSERT_EQUAL_SIZE(
	 "options_string_length",
	 options_string_length,
	 (size_t) 3 );

	compare_result = system_string_compare(
	                  options_string,
	                  _SYSTEM_STRING( "c:h" ),
	                  3 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "compare_result",
	 compare_result,
	 0 );

	/* Test without options
	 */
	result = sigscantools_getopt_get_options_string(
	          sigscan_test_tools_getopt_options,
	          0,
	          options_string,
	          16 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_EQUAL_UINT8(
	 "options_string[ 0 ]",
	 (uint8_t) options_string[ 0 ],
	 0 );

	/* Test error cases
	 */
	result = sigscantools_getopt_get_options_string(
	          NULL,
	          4,
	          options_string,
	          16 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	result = sigscantools_getopt_get_options_string(
	          sigscan_test_tools_getopt_options,
	          4,
	          NULL,
	          16 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	result = sigscantools_getopt_get_options_string(
	          sigscan_test_tools_getopt_options,
	          4,
	          options_string,
	          0 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	result = sigscantools_getopt_get_options_string(
	          sigscan_test_tools_getopt_options,
	          4,
	          options_string,
	          1 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	result = sigscantools_getopt_get_options_string(
	          sigscan_test_tools_getopt_options,
	          4,
	          options_string,
	          3 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	return( 1 );

on_error:
	return( 0 );
}

/* Tests the sigscantools_getopt_wrapped_fprint function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_tools_getopt_wrapped_fprint(
     void )
{
	char buffer[ 256 ];

	FILE *file_stream   = NULL;
	size_t iterator     = 0;
	size_t read_count   = 0;
	int compare_result  = 0;
	int number_of_lines = 0;
	int result          = 0;

	/* Test error cases
	 * The function should return without printing anything
	 */
	sigscantools_getopt_wrapped_fprint(
	 NULL,
	 20,
	 0,
	 "",
	 "The quick brown fox",
	 19 );

	sigscantools_getopt_wrapped_fprint(
	 stdout,
	 0,
	 0,
	 "",
	 "The quick brown fox",
	 19 );

	sigscantools_getopt_wrapped_fprint(
	 stdout,
	 20,
	 -1,
	 "",
	 "The quick brown fox",
	 19 );

	sigscantools_getopt_wrapped_fprint(
	 stdout,
	 20,
	 20,
	 "",
	 "The quick brown fox",
	 19 );

	sigscantools_getopt_wrapped_fprint(
	 stdout,
	 20,
	 0,
	 "",
	 NULL,
	 0 );

	sigscantools_getopt_wrapped_fprint(
	 stdout,
	 20,
	 0,
	 NULL,
	 "The quick brown fox",
	 19 );

	/* Test wrapping a text without indentation
	 */
	file_stream = file_stream_open(
	               _SYSTEM_STRING( "sigscan_test_tools_getopt.log" ),
	               FILE_STREAM_OPEN_WRITE );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "file_stream",
	 file_stream );

	sigscantools_getopt_wrapped_fprint(
	 file_stream,
	 20,
	 0,
	 "",
	 "The quick brown fox jumps over the lazy dog",
	 43 );

	result = file_stream_close(
	          file_stream );

	file_stream = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	file_stream = file_stream_open(
	               _SYSTEM_STRING( "sigscan_test_tools_getopt.log" ),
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
	                  "The quick brown fox",
	                  19 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "compare_result",
	 compare_result,
	 0 );

	SIGSCAN_TEST_ASSERT_EQUAL_UINT8(
	 "buffer[ 20 ]",
	 (uint8_t) buffer[ 20 ],
	 (uint8_t) '\n' );

	for( iterator = 0;
	     iterator < read_count;
	     iterator++ )
	{
		if( buffer[ iterator ] == '\n' )
		{
			number_of_lines++;
		}
	}
	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "number_of_lines",
	 number_of_lines,
	 3 );

	result = file_stream_close(
	          file_stream );

	file_stream = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	/* Test wrapping a text with indentation and embedded newline
	 */
	file_stream = file_stream_open(
	               _SYSTEM_STRING( "sigscan_test_tools_getopt.log" ),
	               FILE_STREAM_OPEN_WRITE );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "file_stream",
	 file_stream );

	sigscantools_getopt_wrapped_fprint(
	 file_stream,
	 20,
	 4,
	 "\t",
	 "The quick brown fox\njumps over the lazy dog",
	 43 );

	result = file_stream_close(
	          file_stream );

	file_stream = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	file_stream = file_stream_open(
	               _SYSTEM_STRING( "sigscan_test_tools_getopt.log" ),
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

/* Tests the sigscantools_getopt_usage_fprint function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_tools_getopt_usage_fprint(
     void )
{
	sigscantools_option_t long_argument_options[ 1 ] = {
		{ 0, "long_source_argument_of_which_the_name_does_not_fit_on_the_first_line_of_the_usage_information", "the source" } };

	char buffer[ 1024 ];

	FILE *file_stream   = NULL;
	char *search_result = NULL;
	void *memset_result = NULL;
	size_t read_count   = 0;
	int result          = 0;

	/* Test error cases
	 * The function should return without printing anything
	 */
	sigscantools_getopt_usage_fprint(
	 NULL,
	 "sigscantest",
	 "Test description",
	 sigscan_test_tools_getopt_options,
	 4 );

	sigscantools_getopt_usage_fprint(
	 stdout,
	 NULL,
	 "Test description",
	 sigscan_test_tools_getopt_options,
	 4 );

	sigscantools_getopt_usage_fprint(
	 stdout,
	 "sigscantest",
	 "Test description",
	 NULL,
	 4 );

	/* Test printing the usage information
	 */
	file_stream = file_stream_open(
	               _SYSTEM_STRING( "sigscan_test_tools_getopt.log" ),
	               FILE_STREAM_OPEN_WRITE );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "file_stream",
	 file_stream );

	sigscantools_getopt_usage_fprint(
	 file_stream,
	 "sigscantest",
	 "Test description",
	 sigscan_test_tools_getopt_options,
	 4 );

	result = file_stream_close(
	          file_stream );

	file_stream = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	file_stream = file_stream_open(
	               _SYSTEM_STRING( "sigscan_test_tools_getopt.log" ),
	               FILE_STREAM_OPEN_READ );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "file_stream",
	 file_stream );

	memset_result = memory_set(
	                 buffer,
	                 0,
	                 sizeof( buffer ) );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "memset_result",
	 memset_result );

	read_count = file_stream_read(
	              file_stream,
	              buffer,
	              sizeof( buffer ) - 1 );

	SIGSCAN_TEST_ASSERT_GREATER_THAN_INT(
	 "read_count",
	 (int) read_count,
	 0 );

	search_result = narrow_string_search_string(
	                 buffer,
	                 "Usage:",
	                 6 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "search_result",
	 search_result );

	search_result = narrow_string_search_string(
	                 buffer,
	                 "path",
	                 4 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "search_result",
	 search_result );

	search_result = narrow_string_search_string(
	                 buffer,
	                 "source",
	                 6 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "search_result",
	 search_result );

	result = file_stream_close(
	          file_stream );

	file_stream = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	/* Test printing usage with long options list triggering line wraps and NULL description
	 */
	file_stream = file_stream_open(
	               _SYSTEM_STRING( "sigscan_test_tools_getopt.log" ),
	               FILE_STREAM_OPEN_WRITE );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "file_stream",
	 file_stream );

	sigscantools_getopt_usage_fprint(
	 file_stream,
	 "sigscantest",
	 NULL,
	 sigscan_test_tools_getopt_long_options,
	 8 );

	result = file_stream_close(
	          file_stream );

	file_stream = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	/* Test printing usage with a fixed position argument that is longer than
	 * the usage line, which is printed on a new line
	 */
	file_stream = file_stream_open(
	               _SYSTEM_STRING( "sigscan_test_tools_getopt.log" ),
	               FILE_STREAM_OPEN_WRITE );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "file_stream",
	 file_stream );

	sigscantools_getopt_usage_fprint(
	 file_stream,
	 "sigscantest",
	 NULL,
	 long_argument_options,
	 1 );

	result = file_stream_close(
	          file_stream );

	file_stream = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	file_stream = file_stream_open(
	               _SYSTEM_STRING( "sigscan_test_tools_getopt.log" ),
	               FILE_STREAM_OPEN_READ );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "file_stream",
	 file_stream );

	read_count = file_stream_read(
	              file_stream,
	              buffer,
	              511 );

	SIGSCAN_TEST_ASSERT_GREATER_THAN_INT(
	 "read_count",
	 (int) read_count,
	 0 );

	buffer[ read_count ] = 0;

	search_result = narrow_string_search_string(
	                 buffer,
	                 "long_source_argument",
	                 read_count );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "search_result",
	 search_result );

	/* Only spaces are expected between the end of line and the argument
	 */
	while( ( search_result > buffer )
	    && ( search_result[ -1 ] == ' ' ) )
	{
		search_result--;
	}
	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "search_result[ -1 ]",
	 (int) search_result[ -1 ],
	 (int) '\n' );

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
	 "sigscantools_getopt_get_options_string",
	 sigscan_test_tools_getopt_get_options_string );

	SIGSCAN_TEST_RUN(
	 "sigscantools_getopt_wrapped_fprint",
	 sigscan_test_tools_getopt_wrapped_fprint );

	SIGSCAN_TEST_RUN(
	 "sigscantools_getopt_usage_fprint",
	 sigscan_test_tools_getopt_usage_fprint );

	return( EXIT_SUCCESS );

on_error:
	return( EXIT_FAILURE );
}
