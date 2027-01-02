/*
 * Library pattern_weights type test program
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
#include <types.h>

#if defined( HAVE_STDLIB_H ) || defined( WINAPI )
#include <stdlib.h>
#endif

#include "sigscan_test_corrupt_list.h"
#include "sigscan_test_libcdata.h"
#include "sigscan_test_libcerror.h"
#include "sigscan_test_libsigscan.h"
#include "sigscan_test_macros.h"
#include "sigscan_test_memory.h"
#include "sigscan_test_unused.h"

#include "../libsigscan/libsigscan_offset_group.h"
#include "../libsigscan/libsigscan_pattern_weights.h"
#include "../libsigscan/libsigscan_weight_group.h"

#if defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT )

/* Tests the libsigscan_pattern_weights_initialize function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_pattern_weights_initialize(
     void )
{
	libcerror_error_t *error                      = NULL;
	libsigscan_pattern_weights_t *pattern_weights = NULL;
	int result                                    = 0;

#if defined( HAVE_SIGSCAN_TEST_MEMORY )
	int number_of_malloc_fail_tests               = 3;
	int number_of_memset_fail_tests               = 1;
	int test_number                               = 0;
#endif

	/* Test regular cases
	 */
	result = libsigscan_pattern_weights_initialize(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "pattern_weights",
	 pattern_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_free(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "pattern_weights",
	 pattern_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libsigscan_pattern_weights_initialize(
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

	pattern_weights = (libsigscan_pattern_weights_t *) 0x12345678UL;

	result = libsigscan_pattern_weights_initialize(
	          &pattern_weights,
	          &error );

	pattern_weights = NULL;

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
		/* Test libsigscan_pattern_weights_initialize with malloc failing
		 */
		sigscan_test_malloc_attempts_before_fail = test_number;

		result = libsigscan_pattern_weights_initialize(
		          &pattern_weights,
		          &error );

		if( sigscan_test_malloc_attempts_before_fail != -1 )
		{
			sigscan_test_malloc_attempts_before_fail = -1;

			if( pattern_weights != NULL )
			{
				libsigscan_pattern_weights_free(
				 &pattern_weights,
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
			 "pattern_weights",
			 pattern_weights );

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
		/* Test libsigscan_pattern_weights_initialize with memset failing
		 */
		sigscan_test_memset_attempts_before_fail = test_number;

		result = libsigscan_pattern_weights_initialize(
		          &pattern_weights,
		          &error );

		if( sigscan_test_memset_attempts_before_fail != -1 )
		{
			sigscan_test_memset_attempts_before_fail = -1;

			if( pattern_weights != NULL )
			{
				libsigscan_pattern_weights_free(
				 &pattern_weights,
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
			 "pattern_weights",
			 pattern_weights );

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
	if( pattern_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &pattern_weights,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_pattern_weights_free function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_pattern_weights_free(
     void )
{
	libcerror_error_t *error = NULL;
	int result               = 0;

	/* Test error cases
	 */
	result = libsigscan_pattern_weights_free(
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

/* Tests the libsigscan_pattern_weights_add_weight function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_pattern_weights_add_weight(
     void )
{
	libcerror_error_t *error                      = NULL;
	libsigscan_pattern_weights_t *pattern_weights = NULL;
	int result                                    = 0;

	/* Initialize test
	 */
	result = libsigscan_pattern_weights_initialize(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "pattern_weights",
	 pattern_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_pattern_weights_add_weight(
	          pattern_weights,
	          0,
	          1,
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
	result = libsigscan_pattern_weights_add_weight(
	          NULL,
	          0,
	          1,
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
	result = libsigscan_pattern_weights_free(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "pattern_weights",
	 pattern_weights );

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
	if( pattern_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &pattern_weights,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_pattern_weights_set_weight function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_pattern_weights_set_weight(
     void )
{
	libcerror_error_t *error                      = NULL;
	libsigscan_pattern_weights_t *pattern_weights = NULL;
	int result                                    = 0;

	/* Initialize test
	 */
	result = libsigscan_pattern_weights_initialize(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "pattern_weights",
	 pattern_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_pattern_weights_set_weight(
	          pattern_weights,
	          0,
	          1,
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
	result = libsigscan_pattern_weights_set_weight(
	          NULL,
	          0,
	          1,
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
	result = libsigscan_pattern_weights_free(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "pattern_weights",
	 pattern_weights );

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
	if( pattern_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &pattern_weights,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_pattern_weights_get_largest_weight function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_pattern_weights_get_largest_weight(
     void )
{
	libcdata_list_t *offset_groups_list           = NULL;
	libcerror_error_t *error                      = NULL;
	libsigscan_pattern_weights_t *pattern_weights = NULL;
	int largest_weight                            = 0;
	int result                                    = 0;

	/* Initialize test
	 */
	result = libsigscan_pattern_weights_initialize(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "pattern_weights",
	 pattern_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_pattern_weights_get_largest_weight(
	          pattern_weights,
	          &largest_weight,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Initialize test
	 */
	result = libsigscan_pattern_weights_add_weight(
	          pattern_weights,
	          0,
	          1,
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
	result = libsigscan_pattern_weights_get_largest_weight(
	          pattern_weights,
	          &largest_weight,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "largest_weight",
	 largest_weight,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libsigscan_pattern_weights_get_largest_weight(
	          NULL,
	          &largest_weight,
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

	result = libsigscan_pattern_weights_get_largest_weight(
	          pattern_weights,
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

	offset_groups_list = pattern_weights->offset_groups_list;

	pattern_weights->offset_groups_list = NULL;

	result = libsigscan_pattern_weights_get_largest_weight(
	          pattern_weights,
	          &largest_weight,
	          &error );

	pattern_weights->offset_groups_list = offset_groups_list;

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
	result = libsigscan_pattern_weights_free(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "pattern_weights",
	 pattern_weights );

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
	if( pattern_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &pattern_weights,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_pattern_weights_get_offset_group function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_pattern_weights_get_offset_group(
     void )
{
	libcdata_list_t *offset_groups_list           = NULL;
	libcerror_error_t *error                      = NULL;
	libsigscan_offset_group_t *offset_group       = NULL;
	libsigscan_pattern_weights_t *pattern_weights = NULL;
	int result                                    = 0;

	/* Initialize test
	 */
	result = libsigscan_pattern_weights_initialize(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "pattern_weights",
	 pattern_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	offset_group = NULL;

	result = libsigscan_pattern_weights_get_offset_group(
	          pattern_weights,
	          1,
	          &offset_group,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Initialize test
	 */
	result = libsigscan_pattern_weights_add_weight(
	          pattern_weights,
	          0,
	          1,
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
	offset_group = NULL;

	result = libsigscan_pattern_weights_get_offset_group(
	          pattern_weights,
	          1,
	          &offset_group,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "offset_group",
	 offset_group );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	offset_group = NULL;

	result = libsigscan_pattern_weights_get_offset_group(
	          NULL,
	          1,
	          &offset_group,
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

	result = libsigscan_pattern_weights_get_offset_group(
	          pattern_weights,
	          1,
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

	offset_groups_list = pattern_weights->offset_groups_list;

	pattern_weights->offset_groups_list = NULL;

	result = libsigscan_pattern_weights_get_offset_group(
	          pattern_weights,
	          1,
	          &offset_group,
	          &error );

	pattern_weights->offset_groups_list = offset_groups_list;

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
	result = libsigscan_pattern_weights_free(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "pattern_weights",
	 pattern_weights );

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
	if( pattern_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &pattern_weights,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_pattern_weights_insert_offset function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_pattern_weights_insert_offset(
     void )
{
	libcdata_list_t *offset_groups_list           = NULL;
	libcerror_error_t *error                      = NULL;
	libsigscan_pattern_weights_t *pattern_weights = NULL;
	int result                                    = 0;

	/* Initialize test
	 */
	result = libsigscan_pattern_weights_initialize(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "pattern_weights",
	 pattern_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_pattern_weights_insert_offset(
	          pattern_weights,
	          0,
	          1,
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
	result = libsigscan_pattern_weights_insert_offset(
	          NULL,
	          0,
	          1,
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

	offset_groups_list = pattern_weights->offset_groups_list;

	pattern_weights->offset_groups_list = NULL;

	result = libsigscan_pattern_weights_insert_offset(
	          pattern_weights,
	          0,
	          1,
	          &error );

	pattern_weights->offset_groups_list = offset_groups_list;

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
	result = libsigscan_pattern_weights_free(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "pattern_weights",
	 pattern_weights );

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
	if( pattern_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &pattern_weights,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_pattern_weights_get_weight_group function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_pattern_weights_get_weight_group(
     void )
{
	libcdata_list_t *weight_groups_list           = NULL;
	libcerror_error_t *error                      = NULL;
	libsigscan_pattern_weights_t *pattern_weights = NULL;
	libsigscan_weight_group_t *weight_group       = NULL;
	int result                                    = 0;

	/* Initialize test
	 */
	result = libsigscan_pattern_weights_initialize(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "pattern_weights",
	 pattern_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	weight_group = NULL;

	result = libsigscan_pattern_weights_get_weight_group(
	          pattern_weights,
	          0,
	          &weight_group,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Initialize test
	 */
	result = libsigscan_pattern_weights_add_weight(
	          pattern_weights,
	          0,
	          1,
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
	weight_group = NULL;

	result = libsigscan_pattern_weights_get_weight_group(
	          pattern_weights,
	          0,
	          &weight_group,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "weight_group",
	 weight_group );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	weight_group = NULL;

	result = libsigscan_pattern_weights_get_weight_group(
	          NULL,
	          0,
	          &weight_group,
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

	result = libsigscan_pattern_weights_get_weight_group(
	          pattern_weights,
	          0,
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

	weight_groups_list = pattern_weights->weight_groups_list;

	pattern_weights->weight_groups_list = NULL;

	result = libsigscan_pattern_weights_get_weight_group(
	          pattern_weights,
	          0,
	          &weight_group,
	          &error );

	pattern_weights->weight_groups_list = weight_groups_list;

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
	result = libsigscan_pattern_weights_free(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "pattern_weights",
	 pattern_weights );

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
	if( pattern_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &pattern_weights,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_pattern_weights_insert_add_weight function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_pattern_weights_insert_add_weight(
     void )
{
	libcdata_list_t *weight_groups_list           = NULL;
	libcerror_error_t *error                      = NULL;
	libsigscan_pattern_weights_t *pattern_weights = NULL;
	int result                                    = 0;

	/* Initialize test
	 */
	result = libsigscan_pattern_weights_initialize(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "pattern_weights",
	 pattern_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_pattern_weights_insert_add_weight(
	          pattern_weights,
	          0,
	          1,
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
	result = libsigscan_pattern_weights_insert_add_weight(
	          NULL,
	          0,
	          1,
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

	weight_groups_list = pattern_weights->weight_groups_list;

	pattern_weights->weight_groups_list = NULL;

	result = libsigscan_pattern_weights_insert_add_weight(
	          pattern_weights,
	          0,
	          1,
	          &error );

	pattern_weights->weight_groups_list = weight_groups_list;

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
	result = libsigscan_pattern_weights_free(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "pattern_weights",
	 pattern_weights );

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
	if( pattern_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &pattern_weights,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_pattern_weights_insert_set_weight function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_pattern_weights_insert_set_weight(
     void )
{
	libcdata_list_t *weight_groups_list           = NULL;
	libcerror_error_t *error                      = NULL;
	libsigscan_pattern_weights_t *pattern_weights = NULL;
	int result                                    = 0;

	/* Initialize test
	 */
	result = libsigscan_pattern_weights_initialize(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "pattern_weights",
	 pattern_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_pattern_weights_insert_set_weight(
	          pattern_weights,
	          0,
	          1,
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
	result = libsigscan_pattern_weights_insert_set_weight(
	          NULL,
	          0,
	          1,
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

	weight_groups_list = pattern_weights->weight_groups_list;

	pattern_weights->weight_groups_list = NULL;

	result = libsigscan_pattern_weights_insert_set_weight(
	          pattern_weights,
	          0,
	          1,
	          &error );

	pattern_weights->weight_groups_list = weight_groups_list;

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
	result = libsigscan_pattern_weights_free(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "pattern_weights",
	 pattern_weights );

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
	if( pattern_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &pattern_weights,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_pattern_weights functions with invalid lists
 * and values
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_pattern_weights_invalid_values(
     void )
{
	libcdata_list_t *saved_list                   = NULL;
	libcerror_error_t *error                      = NULL;
	libsigscan_offset_group_t *offset_group       = NULL;
	libsigscan_pattern_weights_t *pattern_weights = NULL;
	libsigscan_weight_group_t *weight_group       = NULL;
	int result                                    = 0;

#if defined( HAVE_SIGSCAN_TEST_MEMORY )
	int number_of_malloc_fail_tests               = 16;
	int test_number                               = 0;
#endif

	result = libsigscan_pattern_weights_initialize(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test add weight without offset groups list
	 */
	saved_list = pattern_weights->offset_groups_list;
	pattern_weights->offset_groups_list = NULL;

	result = libsigscan_pattern_weights_add_weight(
	          pattern_weights,
	          0,
	          1,
	          &error );

	pattern_weights->offset_groups_list = saved_list;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Test add weight without weight groups list
	 */
	saved_list = pattern_weights->weight_groups_list;
	pattern_weights->weight_groups_list = NULL;

	result = libsigscan_pattern_weights_add_weight(
	          pattern_weights,
	          0,
	          1,
	          &error );

	pattern_weights->weight_groups_list = saved_list;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Test set weight without offset groups list
	 */
	saved_list = pattern_weights->offset_groups_list;
	pattern_weights->offset_groups_list = NULL;

	result = libsigscan_pattern_weights_set_weight(
	          pattern_weights,
	          0,
	          1,
	          &error );

	pattern_weights->offset_groups_list = saved_list;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Test set weight without weight groups list
	 */
	saved_list = pattern_weights->weight_groups_list;
	pattern_weights->weight_groups_list = NULL;

	result = libsigscan_pattern_weights_set_weight(
	          pattern_weights,
	          0,
	          1,
	          &error );

	pattern_weights->weight_groups_list = saved_list;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Test with a missing offset group and weight group
	 */
	result = libsigscan_pattern_weights_free(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_initialize(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_append_value(
	          pattern_weights->offset_groups_list,
	          NULL,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_append_value(
	          pattern_weights->weight_groups_list,
	          NULL,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_get_offset_group(
	          pattern_weights,
	          1,
	          &offset_group,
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

	result = libsigscan_pattern_weights_get_weight_group(
	          pattern_weights,
	          1,
	          &weight_group,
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

	result = libsigscan_pattern_weights_free(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

#if defined( HAVE_SIGSCAN_TEST_MEMORY )

	/* Test number 0 to 15 are for add weight and 16 to 31 for set weight
	 */
	for( test_number = 0;
	     test_number < ( 2 * number_of_malloc_fail_tests );
	     test_number++ )
	{
		result = libsigscan_pattern_weights_initialize(
		          &pattern_weights,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		sigscan_test_malloc_attempts_before_fail = test_number % number_of_malloc_fail_tests;

		if( test_number < number_of_malloc_fail_tests )
		{
			result = libsigscan_pattern_weights_add_weight(
			          pattern_weights,
			          0,
			          1,
			          &error );

		}
		else
		{
			result = libsigscan_pattern_weights_set_weight(
			          pattern_weights,
			          0,
			          1,
			          &error );

		}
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
		result = libsigscan_pattern_weights_free(
		          &pattern_weights,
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
	if( pattern_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &pattern_weights,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_pattern_weights_free function with corrupted lists
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_pattern_weights_free_corrupt_lists(
     void )
{
	int (*value_free_function)(intptr_t **, libcerror_error_t **) = NULL;

	libcdata_list_element_t *element              = NULL;
	libcdata_list_element_t *orphaned_element     = NULL;
	libcerror_error_t *error                      = NULL;
	libsigscan_pattern_weights_t *pattern_weights = NULL;
	int result                                    = 0;

	/* Test a corrupted offset groups list
	 */
	value_free_function = (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_offset_group_free;

	result = libsigscan_pattern_weights_initialize(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_set_weight(
	          pattern_weights,
	          1,
	          1,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_set_weight(
	          pattern_weights,
	          2,
	          2,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_get_first_element(
	          pattern_weights->offset_groups_list,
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

	result = libsigscan_pattern_weights_free(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "pattern_weights",
	 pattern_weights );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = sigscan_test_corrupt_list_free_orphaned_elements(
	          &orphaned_element,
	          value_free_function,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test a corrupted weight groups list
	 */
	value_free_function = (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_weight_group_free;

	result = libsigscan_pattern_weights_initialize(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_set_weight(
	          pattern_weights,
	          1,
	          1,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_set_weight(
	          pattern_weights,
	          2,
	          2,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_get_first_element(
	          pattern_weights->weight_groups_list,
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

	result = libsigscan_pattern_weights_free(
	          &pattern_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "pattern_weights",
	 pattern_weights );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = sigscan_test_corrupt_list_free_orphaned_elements(
	          &orphaned_element,
	          value_free_function,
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
		 value_free_function,
		 NULL );
	}
	if( pattern_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &pattern_weights,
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
	 "libsigscan_pattern_weights_free corrupt lists",
	 sigscan_test_pattern_weights_free_corrupt_lists );

	SIGSCAN_TEST_RUN(
	 "libsigscan_pattern_weights invalid values",
	 sigscan_test_pattern_weights_invalid_values );

	SIGSCAN_TEST_RUN(
	 "libsigscan_pattern_weights_initialize",
	 sigscan_test_pattern_weights_initialize );

	SIGSCAN_TEST_RUN(
	 "libsigscan_pattern_weights_free",
	 sigscan_test_pattern_weights_free );

	SIGSCAN_TEST_RUN(
	 "libsigscan_pattern_weights_add_weight",
	 sigscan_test_pattern_weights_add_weight );

	SIGSCAN_TEST_RUN(
	 "libsigscan_pattern_weights_set_weight",
	 sigscan_test_pattern_weights_set_weight );

	SIGSCAN_TEST_RUN(
	 "libsigscan_pattern_weights_get_largest_weight",
	 sigscan_test_pattern_weights_get_largest_weight );

	SIGSCAN_TEST_RUN(
	 "libsigscan_pattern_weights_get_offset_group",
	 sigscan_test_pattern_weights_get_offset_group );

	SIGSCAN_TEST_RUN(
	 "libsigscan_pattern_weights_insert_offset",
	 sigscan_test_pattern_weights_insert_offset );

	SIGSCAN_TEST_RUN(
	 "libsigscan_pattern_weights_get_weight_group",
	 sigscan_test_pattern_weights_get_weight_group );

	SIGSCAN_TEST_RUN(
	 "libsigscan_pattern_weights_insert_add_weight",
	 sigscan_test_pattern_weights_insert_add_weight );

	SIGSCAN_TEST_RUN(
	 "libsigscan_pattern_weights_insert_set_weight",
	 sigscan_test_pattern_weights_insert_set_weight );

#endif /* defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT ) */

	return( EXIT_SUCCESS );

#if defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT )

on_error:
	return( EXIT_FAILURE );

#endif
}

