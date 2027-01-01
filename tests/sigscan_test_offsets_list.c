/*
 * Library offsets_list type test program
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
#include <types.h>

#if defined( HAVE_STDLIB_H ) || defined( WINAPI )
#include <stdlib.h>
#endif

#include "sigscan_test_libcdata.h"
#include "sigscan_test_libcerror.h"
#include "sigscan_test_libsigscan.h"
#include "sigscan_test_macros.h"
#include "sigscan_test_memory.h"
#include "sigscan_test_unused.h"

#include "../libsigscan/libsigscan_offsets_list.h"

#if defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT )

/* Tests the libsigscan_offset_free function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_offset_free(
     void )
{
	libcerror_error_t *error = NULL;
	off64_t *offset          = NULL;
	int result               = 0;

	/* Test regular cases
	 */
	result = libsigscan_offset_free(
	          &offset,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	offset = (off64_t *) memory_allocate(
	                      sizeof( off64_t ) );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "offset",
	 offset );

	result = libsigscan_offset_free(
	          &offset,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "offset",
	 offset );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libsigscan_offset_free(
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
	if( offset != NULL )
	{
		memory_free(
		 offset );
	}
	return( 0 );
}

/* Tests the libsigscan_offset_clone function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_offset_clone(
     void )
{
	libcerror_error_t *error    = NULL;
	off64_t *destination_offset = NULL;
	off64_t source_offset       = 0;
	int result                  = 0;

	/* Test regular cases
	 */
	result = libsigscan_offset_clone(
	          &destination_offset,
	          &source_offset,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "destination_offset",
	 destination_offset );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	memory_free(
	 destination_offset );

	destination_offset = NULL;

	result = libsigscan_offset_clone(
	          &destination_offset,
	          NULL,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "destination_offset",
	 destination_offset );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libsigscan_offset_clone(
	          NULL,
	          &source_offset,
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

	destination_offset = (off64_t *) 0x12345678UL;

	result = libsigscan_offset_clone(
	          &destination_offset,
	          &source_offset,
	          &error );

	destination_offset = NULL;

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

	/* Test libsigscan_offset_clone with malloc failing
	 */
	sigscan_test_malloc_attempts_before_fail = 0;

	result = libsigscan_offset_clone(
	          &destination_offset,
	          &source_offset,
	          &error );

	if( sigscan_test_malloc_attempts_before_fail != -1 )
	{
		sigscan_test_malloc_attempts_before_fail = -1;

		if( destination_offset != NULL )
		{
			libsigscan_offset_free(
			 &destination_offset,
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
		 "destination_offset",
		 destination_offset );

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
	if( destination_offset != NULL )
	{
		libsigscan_offset_free(
		 &destination_offset,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_offsets_list_compare function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_offsets_list_compare(
     void )
{
	libcerror_error_t *error = NULL;
	off64_t first_offset     = 0;
	off64_t second_offset    = 0;
	int result               = 0;

	/* Test regular cases
	 */
	result = libsigscan_offsets_list_compare(
	          &first_offset,
	          &second_offset,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 LIBCDATA_COMPARE_EQUAL );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	first_offset  = 1;
	second_offset = 2;

	result = libsigscan_offsets_list_compare(
	          &first_offset,
	          &second_offset,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 LIBCDATA_COMPARE_LESS );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	first_offset  = 2;
	second_offset = 1;

	result = libsigscan_offsets_list_compare(
	          &first_offset,
	          &second_offset,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 LIBCDATA_COMPARE_GREATER );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libsigscan_offsets_list_compare(
	          NULL,
	          &second_offset,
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

	result = libsigscan_offsets_list_compare(
	          &first_offset,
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

/* Tests the libsigscan_offsets_list_has_offset function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_offsets_list_has_offset(
     void )
{
	libcdata_list_t *offsets_list = NULL;
	libcerror_error_t *error      = NULL;
	int result                    = 0;

	/* Initialize test
	 */
	result = libcdata_list_initialize(
	          &offsets_list,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "offsets_list",
	 offsets_list );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test empty list
	 */
	result = libsigscan_offsets_list_has_offset(
	          offsets_list,
	          10,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Insert offsets and test found, smaller, and larger values
	 */
	result = libsigscan_offsets_list_insert_offset(
	          offsets_list,
	          10,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_offsets_list_insert_offset(
	          offsets_list,
	          20,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_offsets_list_has_offset(
	          offsets_list,
	          10,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_offsets_list_has_offset(
	          offsets_list,
	          20,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_offsets_list_has_offset(
	          offsets_list,
	          15,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_offsets_list_has_offset(
	          offsets_list,
	          30,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libsigscan_offsets_list_has_offset(
	          NULL,
	          10,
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

	/* Test list element with NULL value
	 */
	result = libcdata_list_append_value(
	          offsets_list,
	          NULL,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_offsets_list_has_offset(
	          offsets_list,
	          30,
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
	result = libcdata_list_free(
	          &offsets_list,
	          (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_offset_free,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "offsets_list",
	 offsets_list );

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
	if( offsets_list != NULL )
	{
		libcdata_list_free(
		 &offsets_list,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_offset_free,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_offsets_list_insert_offset function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_offsets_list_insert_offset(
     void )
{
	libcdata_list_t *offsets_list   = NULL;
	libcerror_error_t *error        = NULL;
	int result                      = 0;

#if defined( HAVE_SIGSCAN_TEST_MEMORY )
	int number_of_malloc_fail_tests = 2;
	int test_number                 = 0;
#endif

	/* Initialize test
	 */
	result = libcdata_list_initialize(
	          &offsets_list,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "offsets_list",
	 offsets_list );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases including duplicate offset
	 */
	result = libsigscan_offsets_list_insert_offset(
	          offsets_list,
	          5,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_offsets_list_insert_offset(
	          offsets_list,
	          5,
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
	result = libsigscan_offsets_list_insert_offset(
	          NULL,
	          5,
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

#if defined( HAVE_SIGSCAN_TEST_MEMORY )

	for( test_number = 0;
	     test_number < number_of_malloc_fail_tests;
	     test_number++ )
	{
		/* Test libsigscan_offsets_list_insert_offset with malloc failing
		 */
		sigscan_test_malloc_attempts_before_fail = test_number;

		result = libsigscan_offsets_list_insert_offset(
		          offsets_list,
		          100 + test_number,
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
	}
#endif /* defined( HAVE_SIGSCAN_TEST_MEMORY ) */

	/* Clean up
	 */
	result = libcdata_list_free(
	          &offsets_list,
	          (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_offset_free,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "offsets_list",
	 offsets_list );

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
	if( offsets_list != NULL )
	{
		libcdata_list_free(
		 &offsets_list,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_offset_free,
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

#if defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT )

	SIGSCAN_TEST_RUN(
	 "libsigscan_offset_free",
	 sigscan_test_offset_free );

	SIGSCAN_TEST_RUN(
	 "libsigscan_offset_clone",
	 sigscan_test_offset_clone );

	SIGSCAN_TEST_RUN(
	 "libsigscan_offsets_list_compare",
	 sigscan_test_offsets_list_compare );

	SIGSCAN_TEST_RUN(
	 "libsigscan_offsets_list_has_offset",
	 sigscan_test_offsets_list_has_offset );

	SIGSCAN_TEST_RUN(
	 "libsigscan_offsets_list_insert_offset",
	 sigscan_test_offsets_list_insert_offset );

#endif /* defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT ) */

	return( EXIT_SUCCESS );

#if defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT )

on_error:
	return( EXIT_FAILURE );

#endif
}
