/*
 * Library scan_tree type test program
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

#include "sigscan_test_libcdata.h"
#include "sigscan_test_libcerror.h"
#include "sigscan_test_libsigscan.h"
#include "sigscan_test_macros.h"
#include "sigscan_test_memory.h"
#include "sigscan_test_unused.h"

#include "../libsigscan/libsigscan_byte_value_group.h"
#include "../libsigscan/libsigscan_definitions.h"
#include "../libsigscan/libsigscan_offset_group.h"
#include "../libsigscan/libsigscan_offsets_list.h"
#include "../libsigscan/libsigscan_pattern_weights.h"
#include "../libsigscan/libsigscan_scan_tree.h"
#include "../libsigscan/libsigscan_scan_tree_node.h"
#include "../libsigscan/libsigscan_signature.h"
#include "../libsigscan/libsigscan_signature_group.h"
#include "../libsigscan/libsigscan_signature_table.h"

#if defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT )

/* Tests the libsigscan_scan_tree_initialize function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_initialize(
     void )
{
	libcerror_error_t *error          = NULL;
	libsigscan_scan_tree_t *scan_tree = NULL;
	int result                        = 0;

#if defined( HAVE_SIGSCAN_TEST_MEMORY )
	int number_of_malloc_fail_tests   = 3;
	int number_of_memset_fail_tests   = 1;
	int test_number                   = 0;
#endif

	/* Test regular cases
	 */
	result = libsigscan_scan_tree_initialize(
	          &scan_tree,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_tree",
	 scan_tree );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_free(
	          &scan_tree,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_tree",
	 scan_tree );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libsigscan_scan_tree_initialize(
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

	scan_tree = (libsigscan_scan_tree_t *) 0x12345678UL;

	result = libsigscan_scan_tree_initialize(
	          &scan_tree,
	          &error );

	scan_tree = NULL;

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
		/* Test libsigscan_scan_tree_initialize with malloc failing
		 */
		sigscan_test_malloc_attempts_before_fail = test_number;

		result = libsigscan_scan_tree_initialize(
		          &scan_tree,
		          &error );

		if( sigscan_test_malloc_attempts_before_fail != -1 )
		{
			sigscan_test_malloc_attempts_before_fail = -1;

			if( scan_tree != NULL )
			{
				libsigscan_scan_tree_free(
				 &scan_tree,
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
			 "scan_tree",
			 scan_tree );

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
		/* Test libsigscan_scan_tree_initialize with memset failing
		 */
		sigscan_test_memset_attempts_before_fail = test_number;

		result = libsigscan_scan_tree_initialize(
		          &scan_tree,
		          &error );

		if( sigscan_test_memset_attempts_before_fail != -1 )
		{
			sigscan_test_memset_attempts_before_fail = -1;

			if( scan_tree != NULL )
			{
				libsigscan_scan_tree_free(
				 &scan_tree,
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
			 "scan_tree",
			 scan_tree );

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
	if( scan_tree != NULL )
	{
		libsigscan_scan_tree_free(
		 &scan_tree,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_scan_tree_free function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_free(
     void )
{
	libcerror_error_t *error = NULL;
	int result               = 0;

	/* Test error cases
	 */
	result = libsigscan_scan_tree_free(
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

/* Tests the libsigscan_scan_tree_build function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_build(
     void )
{
	libcdata_list_t *signatures_list  = NULL;
	libcerror_error_t *error          = NULL;
	libsigscan_scan_tree_t *scan_tree = NULL;
	libsigscan_signature_t *signature = NULL;
	int result                        = 0;

	/* Initialize test
	 */
	result = libsigscan_scan_tree_initialize(
	          &scan_tree,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_tree",
	 scan_tree );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_initialize(
	          &signatures_list,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "signatures_list",
	 signatures_list );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_initialize(
	          &signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "signature",
	 signature );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_set(
	          signature,
	          "test",
	          4,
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

	result = libcdata_list_append_value(
	          signatures_list,
	          (intptr_t *) signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	signature = NULL;

	/* Test regular cases
	 */
	result = libsigscan_scan_tree_build(
	          scan_tree,
	          signatures_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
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
	result = libsigscan_scan_tree_build(
	          NULL,
	          signatures_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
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

	result = libsigscan_scan_tree_build(
	          scan_tree,
	          NULL,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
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

	result = libsigscan_scan_tree_build(
	          scan_tree,
	          signatures_list,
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

	/* Clean up
	 */
	result = libcdata_list_free(
	          &signatures_list,
	          (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "signatures_list",
	 signatures_list );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_free(
	          &scan_tree,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_tree",
	 scan_tree );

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
	if( signature != NULL )
	{
		libsigscan_signature_free(
		 &signature,
		 NULL );
	}
	if( signatures_list != NULL )
	{
		libcdata_list_free(
		 &signatures_list,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
		 NULL );
	}
	if( scan_tree != NULL )
	{
		libsigscan_scan_tree_free(
		 &scan_tree,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_scan_tree_get_pattern_offset_by_byte_value_weights function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_get_pattern_offset_by_byte_value_weights(
     libsigscan_scan_tree_t *scan_tree )
{
	libcerror_error_t *error                         = NULL;
	libsigscan_pattern_weights_t *byte_value_weights = NULL;
	off64_t pattern_offset                           = 0;
	int result                                       = 0;

	/* Initialize test
	 */
	result = libsigscan_pattern_weights_initialize(
	          &byte_value_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "byte_value_weights",
	 byte_value_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_scan_tree_get_pattern_offset_by_byte_value_weights(
	          scan_tree,
	          byte_value_weights,
	          &pattern_offset,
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
	result = libsigscan_scan_tree_get_pattern_offset_by_byte_value_weights(
	          NULL,
	          byte_value_weights,
	          &pattern_offset,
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
	          &byte_value_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "byte_value_weights",
	 byte_value_weights );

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
	if( byte_value_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &byte_value_weights,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_scan_tree_get_pattern_offset_by_occurrence_weights function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_get_pattern_offset_by_occurrence_weights(
     libsigscan_scan_tree_t *scan_tree )
{
	libcerror_error_t *error                         = NULL;
	libsigscan_pattern_weights_t *byte_value_weights = NULL;
	libsigscan_pattern_weights_t *occurrence_weights = NULL;
	off64_t pattern_offset                           = 0;
	int result                                       = 0;

	/* Initialize test
	 */
	result = libsigscan_pattern_weights_initialize(
	          &occurrence_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "occurrence_weights",
	 occurrence_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_initialize(
	          &byte_value_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "byte_value_weights",
	 byte_value_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_scan_tree_get_pattern_offset_by_occurrence_weights(
	          scan_tree,
	          occurrence_weights,
	          byte_value_weights,
	          &pattern_offset,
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
	result = libsigscan_scan_tree_get_pattern_offset_by_occurrence_weights(
	          NULL,
	          occurrence_weights,
	          byte_value_weights,
	          &pattern_offset,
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
	          &byte_value_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "byte_value_weights",
	 byte_value_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_free(
	          &occurrence_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "occurrence_weights",
	 occurrence_weights );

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
	if( byte_value_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &byte_value_weights,
		 NULL );
	}
	if( occurrence_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &occurrence_weights,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_scan_tree_get_pattern_offset_by_similarity_weights function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_get_pattern_offset_by_similarity_weights(
     libsigscan_scan_tree_t *scan_tree )
{
	libcerror_error_t *error                         = NULL;
	libsigscan_pattern_weights_t *byte_value_weights = NULL;
	libsigscan_pattern_weights_t *occurrence_weights = NULL;
	libsigscan_pattern_weights_t *similarity_weights = NULL;
	off64_t pattern_offset                           = 0;
	int result                                       = 0;

	/* Initialize test
	 */
	result = libsigscan_pattern_weights_initialize(
	          &similarity_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "similarity_weights",
	 similarity_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_initialize(
	          &occurrence_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "occurrence_weights",
	 occurrence_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_initialize(
	          &byte_value_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "byte_value_weights",
	 byte_value_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_scan_tree_get_pattern_offset_by_similarity_weights(
	          scan_tree,
	          similarity_weights,
	          occurrence_weights,
	          byte_value_weights,
	          &pattern_offset,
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
	result = libsigscan_scan_tree_get_pattern_offset_by_similarity_weights(
	          NULL,
	          similarity_weights,
	          occurrence_weights,
	          byte_value_weights,
	          &pattern_offset,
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
	          &byte_value_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "byte_value_weights",
	 byte_value_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_free(
	          &occurrence_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "occurrence_weights",
	 occurrence_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_free(
	          &similarity_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "similarity_weights",
	 similarity_weights );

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
	if( byte_value_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &byte_value_weights,
		 NULL );
	}
	if( occurrence_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &occurrence_weights,
		 NULL );
	}
	if( similarity_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &similarity_weights,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_scan_tree_get_most_significant_pattern_offset function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_get_most_significant_pattern_offset(
     libsigscan_scan_tree_t *scan_tree )
{
	libcerror_error_t *error                         = NULL;
	libsigscan_signature_table_t *signature_table    = NULL;
	libsigscan_pattern_weights_t *byte_value_weights = NULL;
	libsigscan_pattern_weights_t *occurrence_weights = NULL;
	libsigscan_pattern_weights_t *similarity_weights = NULL;
	off64_t pattern_offset                           = 0;
	int result                                       = 0;

	/* Initialize test
	 */
	result = libsigscan_signature_table_initialize(
	          &signature_table,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "signature_table",
	 signature_table );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_initialize(
	          &similarity_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "similarity_weights",
	 similarity_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_initialize(
	          &occurrence_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "occurrence_weights",
	 occurrence_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_initialize(
	          &byte_value_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "byte_value_weights",
	 byte_value_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_scan_tree_get_most_significant_pattern_offset(
	          scan_tree,
	          signature_table,
	          similarity_weights,
	          occurrence_weights,
	          byte_value_weights,
	          &pattern_offset,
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
	result = libsigscan_scan_tree_get_most_significant_pattern_offset(
	          NULL,
	          signature_table,
	          similarity_weights,
	          occurrence_weights,
	          byte_value_weights,
	          &pattern_offset,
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
	          &byte_value_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "byte_value_weights",
	 byte_value_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_free(
	          &occurrence_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "occurrence_weights",
	 occurrence_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_free(
	          &similarity_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "similarity_weights",
	 similarity_weights );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_table_free(
	          &signature_table,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "signature_table",
	 signature_table );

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
	if( byte_value_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &byte_value_weights,
		 NULL );
	}
	if( occurrence_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &occurrence_weights,
		 NULL );
	}
	if( similarity_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &similarity_weights,
		 NULL );
	}
	if( signature_table != NULL )
	{
		libsigscan_signature_table_free(
		 &signature_table,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_scan_tree_get_spanning_range function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_get_spanning_range(
     libsigscan_scan_tree_t *scan_tree )
{
	libcerror_error_t *error = NULL;
	uint64_t range_size      = 0;
	uint64_t range_start     = 0;
	int result               = 0;

	/* Test regular cases
	 */
	result = libsigscan_scan_tree_get_spanning_range(
	          scan_tree,
	          &range_size,
	          &range_start,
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
	result = libsigscan_scan_tree_get_spanning_range(
	          NULL,
	          &range_start,
	          &range_size,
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

	result = libsigscan_scan_tree_get_spanning_range(
	          scan_tree,
	          NULL,
	          &range_size,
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

	result = libsigscan_scan_tree_get_spanning_range(
	          scan_tree,
	          &range_start,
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

/* Tests the libsigscan_scan_tree_build_node function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_build_node(
     void )
{
	libcdata_list_t *offsets_ignore_list          = NULL;
	libcdata_list_t *signatures_list              = NULL;
	libcerror_error_t *error                      = NULL;
	libsigscan_scan_tree_t *scan_tree             = NULL;
	libsigscan_scan_tree_node_t *scan_tree_node   = NULL;
	libsigscan_signature_t *signature             = NULL;
	libsigscan_signature_table_t *signature_table = NULL;
	int result                                    = 0;

#if defined( HAVE_SIGSCAN_TEST_MEMORY )
	int number_of_malloc_fail_tests               = 20;
	int test_number                               = 0;
#endif

	/* Initialize test with signatures that exercise branching, nested nodes,
	 * and remaining-signatures default nodes (1 and >1 remaining signatures)
	 */
	result = libsigscan_scan_tree_initialize(
	          &scan_tree,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_initialize(
	          &signatures_list,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_initialize(
	          &signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_signature_set(
	          signature,
	          "sig1",
	          4,
	          0,
	          (uint8_t *) "\x01\x02\x03",
	          3,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libcdata_list_append_value(
	          signatures_list,
	          (intptr_t *) signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	signature = NULL;

	result = libsigscan_signature_initialize(
	          &signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_signature_set(
	          signature,
	          "sig2",
	          4,
	          0,
	          (uint8_t *) "\x01\x02\x04",
	          3,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libcdata_list_append_value(
	          signatures_list,
	          (intptr_t *) signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	signature = NULL;

	result = libsigscan_signature_initialize(
	          &signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_signature_set(
	          signature,
	          "sig3",
	          4,
	          8,
	          (uint8_t *) "\xfe\xfd",
	          2,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libcdata_list_append_value(
	          signatures_list,
	          (intptr_t *) signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	signature = NULL;

	result = libsigscan_signature_initialize(
	          &signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_signature_set(
	          signature,
	          "sig4",
	          4,
	          16,
	          (uint8_t *) "\xfa\xfb",
	          2,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libcdata_list_append_value(
	          signatures_list,
	          (intptr_t *) signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	signature = NULL;

	result = libsigscan_signature_table_initialize(
	          &signature_table,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libcdata_list_initialize(
	          &offsets_ignore_list,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_signature_table_fill(
	          signature_table,
	          signatures_list,
	          offsets_ignore_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          18,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	/* Test regular case
	 */
	result = libsigscan_scan_tree_build_node(
	          scan_tree,
	          signature_table,
	          offsets_ignore_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          18,
	          &scan_tree_node,
	          0,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_tree_node",
	 scan_tree_node );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_node_free(
	          &scan_tree_node,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	/* Test error cases
	 */
	result = libsigscan_scan_tree_build_node(
	          NULL,
	          signature_table,
	          offsets_ignore_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          18,
	          &scan_tree_node,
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

	result = libsigscan_scan_tree_build_node(
	          scan_tree,
	          signature_table,
	          offsets_ignore_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          18,
	          NULL,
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

	scan_tree_node = (libsigscan_scan_tree_node_t *) 0x12345678UL;

	result = libsigscan_scan_tree_build_node(
	          scan_tree,
	          signature_table,
	          offsets_ignore_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          18,
	          &scan_tree_node,
	          0,
	          &error );

	scan_tree_node = NULL;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scan_tree_build_node(
	          scan_tree,
	          signature_table,
	          offsets_ignore_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          18,
	          &scan_tree_node,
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

	result = libsigscan_scan_tree_build_node(
	          scan_tree,
	          signature_table,
	          offsets_ignore_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          18,
	          &scan_tree_node,
	          LIBSIGSCAN_MAXIMUM_SCAN_TREE_RECURSION_DEPTH + 1,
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

	result = libsigscan_scan_tree_build_node(
	          scan_tree,
	          NULL,
	          offsets_ignore_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          18,
	          &scan_tree_node,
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

	result = libsigscan_scan_tree_build_node(
	          scan_tree,
	          signature_table,
	          NULL,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          18,
	          &scan_tree_node,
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

#if defined( HAVE_SIGSCAN_TEST_MEMORY )

	for( test_number = 0;
	     test_number < number_of_malloc_fail_tests;
	     test_number++ )
	{
		/* Test libsigscan_scan_tree_build_node with malloc failing
		 */
		sigscan_test_malloc_attempts_before_fail = test_number;

		result = libsigscan_scan_tree_build_node(
		          scan_tree,
		          signature_table,
		          offsets_ignore_list,
		          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
		          18,
		          &scan_tree_node,
		          0,
		          &error );

		if( sigscan_test_malloc_attempts_before_fail != -1 )
		{
			sigscan_test_malloc_attempts_before_fail = -1;

			if( scan_tree_node != NULL )
			{
				libsigscan_scan_tree_node_free(
				 &scan_tree_node,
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
			 "scan_tree_node",
			 scan_tree_node );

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
	          &offsets_ignore_list,
	          (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_offset_free,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_signature_table_free(
	          &signature_table,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libcdata_list_free(
	          &signatures_list,
	          (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scan_tree_free(
	          &scan_tree,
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
	if( scan_tree_node != NULL )
	{
		libsigscan_scan_tree_node_free(
		 &scan_tree_node,
		 NULL );
	}
	if( offsets_ignore_list != NULL )
	{
		libcdata_list_free(
		 &offsets_ignore_list,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_offset_free,
		 NULL );
	}
	if( signature_table != NULL )
	{
		libsigscan_signature_table_free(
		 &signature_table,
		 NULL );
	}
	if( signature != NULL )
	{
		libsigscan_signature_free(
		 &signature,
		 NULL );
	}
	if( signatures_list != NULL )
	{
		libcdata_list_free(
		 &signatures_list,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
		 NULL );
	}
	if( scan_tree != NULL )
	{
		libsigscan_scan_tree_free(
		 &scan_tree,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_scan_tree_fill_pattern_weights function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_fill_pattern_weights(
     void )
{
	libcdata_list_t *offsets_ignore_list             = NULL;
	libcdata_list_t *signatures_list                 = NULL;
	libcerror_error_t *error                         = NULL;
	libsigscan_pattern_weights_t *byte_value_weights = NULL;
	libsigscan_pattern_weights_t *occurrence_weights = NULL;
	libsigscan_pattern_weights_t *similarity_weights = NULL;
	libsigscan_scan_tree_t *scan_tree                = NULL;
	libsigscan_signature_t *signature                = NULL;
	libsigscan_signature_table_t *signature_table    = NULL;
	int result                                       = 0;

	/* Initialize test
	 */
	result = libsigscan_scan_tree_initialize(
	          &scan_tree,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libcdata_list_initialize(
	          &signatures_list,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_signature_initialize(
	          &signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_signature_set(
	          signature,
	          "sig1",
	          4,
	          0,
	          (uint8_t *) "\x05\x06",
	          2,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libcdata_list_append_value(
	          signatures_list,
	          (intptr_t *) signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	signature = NULL;

	result = libsigscan_signature_initialize(
	          &signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_signature_set(
	          signature,
	          "sig2",
	          4,
	          0,
	          (uint8_t *) "\x05\x07",
	          2,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libcdata_list_append_value(
	          signatures_list,
	          (intptr_t *) signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	signature = NULL;

	result = libsigscan_signature_table_initialize(
	          &signature_table,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libcdata_list_initialize(
	          &offsets_ignore_list,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_signature_table_fill(
	          signature_table,
	          signatures_list,
	          offsets_ignore_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          2,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_pattern_weights_initialize(
	          &similarity_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_pattern_weights_initialize(
	          &occurrence_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_pattern_weights_initialize(
	          &byte_value_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	/* Test regular case
	 */
	result = libsigscan_scan_tree_fill_pattern_weights(
	          scan_tree,
	          signature_table,
	          similarity_weights,
	          occurrence_weights,
	          byte_value_weights,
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
	result = libsigscan_scan_tree_fill_pattern_weights(
	          NULL,
	          signature_table,
	          similarity_weights,
	          occurrence_weights,
	          byte_value_weights,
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

	result = libsigscan_scan_tree_fill_pattern_weights(
	          scan_tree,
	          NULL,
	          similarity_weights,
	          occurrence_weights,
	          byte_value_weights,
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

	result = libsigscan_scan_tree_fill_pattern_weights(
	          scan_tree,
	          signature_table,
	          NULL,
	          occurrence_weights,
	          byte_value_weights,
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

	result = libsigscan_scan_tree_fill_pattern_weights(
	          scan_tree,
	          signature_table,
	          similarity_weights,
	          NULL,
	          byte_value_weights,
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

	result = libsigscan_scan_tree_fill_pattern_weights(
	          scan_tree,
	          signature_table,
	          similarity_weights,
	          occurrence_weights,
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
	libsigscan_pattern_weights_free(
	 &byte_value_weights,
	 NULL );
	libsigscan_pattern_weights_free(
	 &occurrence_weights,
	 NULL );
	libsigscan_pattern_weights_free(
	 &similarity_weights,
	 NULL );
	libcdata_list_free(
	 &offsets_ignore_list,
	 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_offset_free,
	 NULL );
	libsigscan_signature_table_free(
	 &signature_table,
	 NULL );
	libcdata_list_free(
	 &signatures_list,
	 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
	 NULL );
	libsigscan_scan_tree_free(
	 &scan_tree,
	 NULL );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( byte_value_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &byte_value_weights,
		 NULL );
	}
	if( occurrence_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &occurrence_weights,
		 NULL );
	}
	if( similarity_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &similarity_weights,
		 NULL );
	}
	if( offsets_ignore_list != NULL )
	{
		libcdata_list_free(
		 &offsets_ignore_list,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_offset_free,
		 NULL );
	}
	if( signature_table != NULL )
	{
		libsigscan_signature_table_free(
		 &signature_table,
		 NULL );
	}
	if( signature != NULL )
	{
		libsigscan_signature_free(
		 &signature,
		 NULL );
	}
	if( signatures_list != NULL )
	{
		libcdata_list_free(
		 &signatures_list,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
		 NULL );
	}
	if( scan_tree != NULL )
	{
		libsigscan_scan_tree_free(
		 &scan_tree,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_scan_tree_fill_range_list function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_fill_range_list(
     void )
{
	libcdata_list_t *signatures_list  = NULL;
	libcerror_error_t *error          = NULL;
	libsigscan_scan_tree_t *scan_tree = NULL;
	libsigscan_signature_t *signature = NULL;
	int result                        = 0;

	/* Initialize test with start, end, and unbound signatures
	 */
	result = libsigscan_scan_tree_initialize(
	          &scan_tree,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libcdata_list_initialize(
	          &signatures_list,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_signature_initialize(
	          &signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_signature_set(
	          signature,
	          "start",
	          5,
	          0,
	          (uint8_t *) "ABCD",
	          4,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libcdata_list_append_value(
	          signatures_list,
	          (intptr_t *) signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	signature = NULL;

	result = libsigscan_signature_initialize(
	          &signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_signature_set(
	          signature,
	          "end",
	          3,
	          16,
	          (uint8_t *) "EFGH",
	          4,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_END,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libcdata_list_append_value(
	          signatures_list,
	          (intptr_t *) signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	signature = NULL;

	result = libsigscan_signature_initialize(
	          &signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_signature_set(
	          signature,
	          "unbound",
	          7,
	          0,
	          (uint8_t *) "IJKL",
	          4,
	          LIBSIGSCAN_SIGNATURE_FLAG_NO_OFFSET,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libcdata_list_append_value(
	          signatures_list,
	          (intptr_t *) signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	signature = NULL;

	/* Test regular cases for all three pattern offset modes
	 */
	result = libsigscan_scan_tree_fill_range_list(
	          scan_tree,
	          signatures_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_fill_range_list(
	          scan_tree,
	          signatures_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_END,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_fill_range_list(
	          scan_tree,
	          signatures_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_UNBOUND,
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
	result = libsigscan_scan_tree_fill_range_list(
	          NULL,
	          signatures_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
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

	result = libsigscan_scan_tree_fill_range_list(
	          scan_tree,
	          signatures_list,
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

	result = libsigscan_scan_tree_fill_range_list(
	          scan_tree,
	          NULL,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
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

	/* Test list element with NULL signature
	 */
	result = libcdata_list_append_value(
	          signatures_list,
	          NULL,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scan_tree_fill_range_list(
	          scan_tree,
	          signatures_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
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
	libcdata_list_free(
	 &signatures_list,
	 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
	 NULL );
	libsigscan_scan_tree_free(
	 &scan_tree,
	 NULL );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( signature != NULL )
	{
		libsigscan_signature_free(
		 &signature,
		 NULL );
	}
	if( signatures_list != NULL )
	{
		libcdata_list_free(
		 &signatures_list,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
		 NULL );
	}
	if( scan_tree != NULL )
	{
		libsigscan_scan_tree_free(
		 &scan_tree,
		 NULL );
	}
	return( 0 );
}

/* Creates a signatures list with a specific number of signatures
 * that differ in their last byte, signatures 7 and up have another pattern offset
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_create_signatures_list(
     libcdata_list_t **signatures_list,
     int number_of_signatures )
{
	uint8_t pattern[ 8 ] = {
		0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x90 };

	libcerror_error_t *error          = NULL;
	libsigscan_signature_t *signature = NULL;
	int result                        = 0;
	int signature_index               = 0;

	result = libcdata_list_initialize(
	          signatures_list,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	for( signature_index = 0;
	     signature_index < number_of_signatures;
	     signature_index++ )
	{
		pattern[ 7 ] = (uint8_t) ( 0x90 + signature_index );

		/* The bytes at index 3 and 5 differ between groups of 4 and 2 signatures
		 */
		pattern[ 3 ] = (uint8_t) ( 0x84 + ( signature_index / 4 ) );
		pattern[ 5 ] = (uint8_t) ( 0x86 + ( signature_index / 2 ) );

		result = libsigscan_signature_initialize(
		          &signature,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_signature_set(
		          signature,
		          "test",
		          4,
		          ( signature_index < 6 ) ? 0 : 16,
		          pattern,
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

		result = libcdata_list_append_value(
		          *signatures_list,
		          (intptr_t *) signature,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		signature = NULL;
	}
	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( signature != NULL )
	{
		libsigscan_signature_free(
		 &signature,
		 NULL );
	}
	return( 0 );
}

/* Tests the error cases of the scan tree functions that use a signature table
 * with invalid values
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_signature_table_errors(
     void )
{
	libcdata_list_t *missing_value_list                 = NULL;
	libcdata_list_t *offsets_ignore_list                = NULL;
	libcdata_list_t *saved_list                         = NULL;
	libcdata_list_t *signatures_list                    = NULL;
	libcerror_error_t *error                            = NULL;
	libsigscan_byte_value_group_t *byte_value_group     = NULL;
	libsigscan_pattern_weights_t *byte_value_weights    = NULL;
	libsigscan_pattern_weights_t *occurrence_weights    = NULL;
	libsigscan_pattern_weights_t *similarity_weights    = NULL;
	libsigscan_scan_tree_node_t *scan_tree_node         = NULL;
	libsigscan_scan_tree_t *scan_tree                   = NULL;
	libsigscan_signature_group_t *signature_group       = NULL;
	libsigscan_signature_table_t *signature_table       = NULL;
	off64_t pattern_offset                              = 0;
	int result                                          = 0;

	/* Initialize test
	 */
	result = sigscan_test_scan_tree_create_signatures_list(
	          &signatures_list,
	          3 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libcdata_list_initialize(
	          &offsets_ignore_list,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_table_initialize(
	          &signature_table,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_table_fill(
	          signature_table,
	          signatures_list,
	          offsets_ignore_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          8,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_initialize(
	          &scan_tree,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_initialize(
	          &similarity_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_initialize(
	          &occurrence_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_initialize(
	          &byte_value_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test a signature table without a signatures list
	 */
	saved_list                       = signature_table->signatures_list;
	signature_table->signatures_list = NULL;

	result = libsigscan_scan_tree_get_most_significant_pattern_offset(
	          scan_tree,
	          signature_table,
	          similarity_weights,
	          occurrence_weights,
	          byte_value_weights,
	          &pattern_offset,
	          &error );

	signature_table->signatures_list = saved_list;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Test a signature table without a byte value groups list when none of
	 * the weights provide a pattern offset
	 */
	saved_list                              = signature_table->byte_value_groups_list;
	signature_table->byte_value_groups_list = NULL;

	result = libsigscan_scan_tree_get_most_significant_pattern_offset(
	          scan_tree,
	          signature_table,
	          similarity_weights,
	          occurrence_weights,
	          byte_value_weights,
	          &pattern_offset,
	          &error );

	signature_table->byte_value_groups_list = saved_list;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Test a byte value groups list of which the first value is missing
	 */
	result = libcdata_list_initialize(
	          &missing_value_list,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_append_value(
	          missing_value_list,
	          NULL,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	saved_list                              = signature_table->byte_value_groups_list;
	signature_table->byte_value_groups_list = missing_value_list;

	result = libsigscan_scan_tree_get_most_significant_pattern_offset(
	          scan_tree,
	          signature_table,
	          similarity_weights,
	          occurrence_weights,
	          byte_value_weights,
	          &pattern_offset,
	          &error );

	signature_table->byte_value_groups_list = saved_list;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	saved_list                              = signature_table->byte_value_groups_list;
	signature_table->byte_value_groups_list = missing_value_list;

	result = libsigscan_scan_tree_fill_pattern_weights(
	          scan_tree,
	          signature_table,
	          similarity_weights,
	          occurrence_weights,
	          byte_value_weights,
	          &error );

	signature_table->byte_value_groups_list = saved_list;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libcdata_list_free(
	          &missing_value_list,
	          NULL,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* The byte value group of the last pattern offset has 3 signature groups
	 */
	result = libsigscan_signature_table_get_byte_value_group_by_index(
	          signature_table,
	          7,
	          &byte_value_group,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test without occurrence weights
	 */
	result = libsigscan_scan_tree_fill_pattern_weights(
	          scan_tree,
	          signature_table,
	          similarity_weights,
	          NULL,
	          byte_value_weights,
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

	/* Test without byte value weights
	 */
	result = libsigscan_scan_tree_fill_pattern_weights(
	          scan_tree,
	          signature_table,
	          similarity_weights,
	          occurrence_weights,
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

	/* Test byte value group without signature groups list
	 */
	saved_list                                = byte_value_group->signature_groups_list;
	byte_value_group->signature_groups_list = NULL;

	result = libsigscan_scan_tree_fill_pattern_weights(
	          scan_tree,
	          signature_table,
	          similarity_weights,
	          occurrence_weights,
	          byte_value_weights,
	          &error );

	byte_value_group->signature_groups_list = saved_list;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_byte_value_group_get_signature_group_by_index(
	          byte_value_group,
	          0,
	          &signature_group,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test signature group without signatures list
	 */
	saved_list                       = signature_group->signatures_list;
	signature_group->signatures_list = NULL;

	result = libsigscan_scan_tree_fill_pattern_weights(
	          scan_tree,
	          signature_table,
	          similarity_weights,
	          occurrence_weights,
	          byte_value_weights,
	          &error );

	signature_group->signatures_list = saved_list;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* The byte value group of the first pattern offset has 1 signature group
	 * with 3 signatures, which is added to the similarity weights
	 */
	/* Test without similarity weights
	 */
	result = libsigscan_scan_tree_fill_pattern_weights(
	          scan_tree,
	          signature_table,
	          NULL,
	          occurrence_weights,
	          byte_value_weights,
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

	/* Test build node with a signature table without a signatures list
	 */
	saved_list                       = signature_table->signatures_list;
	signature_table->signatures_list = NULL;

	result = libsigscan_scan_tree_build_node(
	          scan_tree,
	          signature_table,
	          offsets_ignore_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          8,
	          &scan_tree_node,
	          0,
	          &error );

	signature_table->signatures_list = saved_list;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_tree_node",
	 scan_tree_node );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_pattern_weights_free(
	          &byte_value_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_free(
	          &occurrence_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_free(
	          &similarity_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_free(
	          &scan_tree,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_table_free(
	          &signature_table,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_free(
	          &offsets_ignore_list,
	          (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_offset_free,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_free(
	          &signatures_list,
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
	if( byte_value_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &byte_value_weights,
		 NULL );
	}
	if( occurrence_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &occurrence_weights,
		 NULL );
	}
	if( similarity_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &similarity_weights,
		 NULL );
	}
	if( scan_tree != NULL )
	{
		libsigscan_scan_tree_free(
		 &scan_tree,
		 NULL );
	}
	if( signature_table != NULL )
	{
		libsigscan_signature_table_free(
		 &signature_table,
		 NULL );
	}
	if( missing_value_list != NULL )
	{
		libcdata_list_free(
		 &missing_value_list,
		 NULL,
		 NULL );
	}
	if( offsets_ignore_list != NULL )
	{
		libcdata_list_free(
		 &offsets_ignore_list,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_offset_free,
		 NULL );
	}
	if( signatures_list != NULL )
	{
		libcdata_list_free(
		 &signatures_list,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_scan_tree_get_most_significant_pattern_offset and
 * libsigscan_scan_tree_build_node functions with invalid values
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_number_of_signatures_errors(
     void )
{
	libcdata_list_t *offsets_ignore_list            = NULL;
	libcdata_list_t *saved_list                     = NULL;
	libcdata_list_t *signatures_list                = NULL;
	libcerror_error_t *error                        = NULL;
	libsigscan_byte_value_group_t *byte_value_group = NULL;
	libsigscan_pattern_weights_t *pattern_weights   = NULL;
	libsigscan_scan_tree_node_t *scan_tree_node     = NULL;
	libsigscan_scan_tree_t *scan_tree               = NULL;
	libsigscan_signature_group_t *signature_group   = NULL;
	libsigscan_signature_table_t *signature_table   = NULL;
	off64_t pattern_offset                          = 0;
	int byte_value_group_index                      = 0;
	int number_of_byte_value_groups                 = 0;
	int number_of_signatures                        = 0;
	int result                                      = 0;

	/* The pattern offset of 1, 2 and more signatures is determined by
	 * different weights
	 */
	for( number_of_signatures = 1;
	     number_of_signatures <= 3;
	     number_of_signatures++ )
	{
		result = sigscan_test_scan_tree_create_signatures_list(
		          &signatures_list,
		          number_of_signatures );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		result = libcdata_list_initialize(
		          &offsets_ignore_list,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_signature_table_initialize(
		          &signature_table,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_signature_table_fill(
		          signature_table,
		          signatures_list,
		          offsets_ignore_list,
		          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
		          8,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_scan_tree_initialize(
		          &scan_tree,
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

		saved_list                          = pattern_weights->offset_groups_list;
		pattern_weights->offset_groups_list = NULL;

		result = libsigscan_scan_tree_get_most_significant_pattern_offset(
		          scan_tree,
		          signature_table,
		          pattern_weights,
		          pattern_weights,
		          pattern_weights,
		          &pattern_offset,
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

		result = libsigscan_scan_tree_free(
		          &scan_tree,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_signature_table_free(
		          &signature_table,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libcdata_list_free(
		          &offsets_ignore_list,
		          (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_offset_free,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libcdata_list_free(
		          &signatures_list,
		          (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );
	}
	/* Test a byte value group with an empty signature group
	 */
	result = sigscan_test_scan_tree_create_signatures_list(
	          &signatures_list,
	          1 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libcdata_list_initialize(
	          &offsets_ignore_list,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_table_initialize(
	          &signature_table,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_table_fill(
	          signature_table,
	          signatures_list,
	          offsets_ignore_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          8,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_initialize(
	          &scan_tree,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_table_get_number_of_byte_value_groups(
	          signature_table,
	          &number_of_byte_value_groups,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	for( byte_value_group_index = 0;
	     byte_value_group_index < number_of_byte_value_groups;
	     byte_value_group_index++ )
	{
		result = libsigscan_signature_table_get_byte_value_group_by_index(
		          signature_table,
		          byte_value_group_index,
		          &byte_value_group,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_signature_group_initialize(
		          &signature_group,
		          'z',
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libcdata_list_append_value(
		          byte_value_group->signature_groups_list,
		          (intptr_t *) signature_group,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		signature_group = NULL;
	}
	result = libsigscan_scan_tree_build_node(
	          scan_tree,
	          signature_table,
	          offsets_ignore_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          8,
	          &scan_tree_node,
	          0,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_tree_node",
	 scan_tree_node );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scan_tree_free(
	          &scan_tree,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_table_free(
	          &signature_table,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_free(
	          &offsets_ignore_list,
	          (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_offset_free,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_free(
	          &signatures_list,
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
	if( signature_group != NULL )
	{
		libsigscan_signature_group_free(
		 &signature_group,
		 NULL );
	}
	if( pattern_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &pattern_weights,
		 NULL );
	}
	if( scan_tree_node != NULL )
	{
		libsigscan_scan_tree_node_free(
		 &scan_tree_node,
		 NULL );
	}
	if( scan_tree != NULL )
	{
		libsigscan_scan_tree_free(
		 &scan_tree,
		 NULL );
	}
	if( signature_table != NULL )
	{
		libsigscan_signature_table_free(
		 &signature_table,
		 NULL );
	}
	if( offsets_ignore_list != NULL )
	{
		libcdata_list_free(
		 &offsets_ignore_list,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_offset_free,
		 NULL );
	}
	if( signatures_list != NULL )
	{
		libcdata_list_free(
		 &signatures_list,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
		 NULL );
	}
	return( 0 );
}

/* Determines the pattern offset by similarity weights (0), occurrence weights (1)
 * or byte value weights (2)
 * Returns the result of the corresponding scan tree function
 */
int sigscan_test_scan_tree_get_pattern_offset_by_weights(
     int weights_type,
     libsigscan_scan_tree_t *scan_tree,
     libsigscan_pattern_weights_t *pattern_weights,
     libsigscan_pattern_weights_t *occurrence_weights,
     libsigscan_pattern_weights_t *byte_value_weights,
     off64_t *pattern_offset,
     libcerror_error_t **error )
{
	if( weights_type == 0 )
	{
		return( libsigscan_scan_tree_get_pattern_offset_by_similarity_weights(
		         scan_tree,
		         pattern_weights,
		         occurrence_weights,
		         byte_value_weights,
		         pattern_offset,
		         error ) );
	}
	if( weights_type == 1 )
	{
		return( libsigscan_scan_tree_get_pattern_offset_by_occurrence_weights(
		         scan_tree,
		         pattern_weights,
		         byte_value_weights,
		         pattern_offset,
		         error ) );
	}
	return( libsigscan_scan_tree_get_pattern_offset_by_byte_value_weights(
	         scan_tree,
	         pattern_weights,
	         pattern_offset,
	         error ) );
}

/* Tests the error cases of the pattern offset by weights functions with
 * invalid pattern weights
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_get_pattern_offset_errors(
     void )
{
	libcdata_array_t *saved_array                    = NULL;
	libcdata_list_t *saved_list                      = NULL;
	libcerror_error_t *error                         = NULL;
	libsigscan_offset_group_t *offset_group          = NULL;
	libsigscan_pattern_weights_t *byte_value_weights = NULL;
	libsigscan_pattern_weights_t *empty_weights      = NULL;
	libsigscan_pattern_weights_t *one_weights        = NULL;
	libsigscan_pattern_weights_t *pattern_weights    = NULL;
	libsigscan_pattern_weights_t *two_weights        = NULL;
	libsigscan_scan_tree_t *scan_tree                = NULL;
	off64_t *offset_value                            = NULL;
	off64_t pattern_offset                           = 0;
	int number_of_offsets                            = 0;
	int result                                       = 0;
	int test_number                                  = 0;

	/* Initialize test
	 * empty weights has a weight without offsets, one weights has 1 offset
	 * and two weights has 2 offsets with the same weight
	 */
	result = libsigscan_scan_tree_initialize(
	          &scan_tree,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_initialize(
	          &byte_value_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_initialize(
	          &empty_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_initialize(
	          &one_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_initialize(
	          &two_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_offset_group_initialize(
	          &offset_group,
	          1,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_append_value(
	          empty_weights->offset_groups_list,
	          (intptr_t *) offset_group,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	offset_group = NULL;

	result = libsigscan_pattern_weights_set_weight(
	          one_weights,
	          1,
	          2,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_set_weight(
	          two_weights,
	          1,
	          2,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_set_weight(
	          two_weights,
	          3,
	          2,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test similarity, occurrence and byte value weights
	 */
	for( test_number = 0;
	     test_number < 3;
	     test_number++ )
	{
		/* Test without offset groups list
		 */
		saved_list                      = two_weights->offset_groups_list;
		two_weights->offset_groups_list = NULL;

		result = sigscan_test_scan_tree_get_pattern_offset_by_weights(
		          test_number,
		          scan_tree,
		          two_weights,
		          empty_weights,
		          byte_value_weights,
		          &pattern_offset,
		          &error );

		two_weights->offset_groups_list = saved_list;

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );

		/* Test an offset group without offsets array
		 */
		result = libsigscan_pattern_weights_get_offset_group(
		          two_weights,
		          2,
		          &offset_group,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		saved_array                 = offset_group->offsets_array;
		offset_group->offsets_array = NULL;

		result = sigscan_test_scan_tree_get_pattern_offset_by_weights(
		          test_number,
		          scan_tree,
		          two_weights,
		          empty_weights,
		          byte_value_weights,
		          &pattern_offset,
		          &error );

		offset_group->offsets_array = saved_array;

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );

		/* Test a missing offset in a group of 1 and of 2 offsets
		 */
		for( number_of_offsets = 1;
		     number_of_offsets <= 2;
		     number_of_offsets++ )
		{
			pattern_weights = ( number_of_offsets == 1 ) ? one_weights : two_weights;

			result = libsigscan_pattern_weights_get_offset_group(
			          pattern_weights,
			          2,
			          &offset_group,
			          &error );

			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 1 );

			SIGSCAN_TEST_ASSERT_IS_NULL(
			 "error",
			 error );

			result = libcdata_array_get_entry_by_index(
			          offset_group->offsets_array,
			          0,
			          (intptr_t **) &offset_value,
			          &error );

			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 1 );

			SIGSCAN_TEST_ASSERT_IS_NULL(
			 "error",
			 error );

			result = libcdata_array_set_entry_by_index(
			          offset_group->offsets_array,
			          0,
			          NULL,
			          &error );

			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 1 );

			SIGSCAN_TEST_ASSERT_IS_NULL(
			 "error",
			 error );

			result = sigscan_test_scan_tree_get_pattern_offset_by_weights(
			          test_number,
			          scan_tree,
			          pattern_weights,
			          empty_weights,
			          byte_value_weights,
			          &pattern_offset,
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

			result = libcdata_array_set_entry_by_index(
			          offset_group->offsets_array,
			          0,
			          (intptr_t *) offset_value,
			          &error );

			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 1 );

			SIGSCAN_TEST_ASSERT_IS_NULL(
			 "error",
			 error );

			offset_value = NULL;
		}
		/* Test without a pattern offset
		 */
		result = sigscan_test_scan_tree_get_pattern_offset_by_weights(
		          test_number,
		          scan_tree,
		          two_weights,
		          empty_weights,
		          byte_value_weights,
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
	}
	/* Test similarity weights with occurrence weights without weight groups list
	 */
	saved_list = empty_weights->weight_groups_list;
	empty_weights->weight_groups_list = NULL;

	result = libsigscan_scan_tree_get_pattern_offset_by_similarity_weights(
	          scan_tree,
	          two_weights,
	          empty_weights,
	          byte_value_weights,
	          &pattern_offset,
	          &error );

	empty_weights->weight_groups_list = saved_list;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Test similarity weights with byte value weights without weight groups list
	 */
	saved_list = byte_value_weights->weight_groups_list;
	byte_value_weights->weight_groups_list = NULL;

	result = libsigscan_scan_tree_get_pattern_offset_by_similarity_weights(
	          scan_tree,
	          two_weights,
	          empty_weights,
	          byte_value_weights,
	          &pattern_offset,
	          &error );

	byte_value_weights->weight_groups_list = saved_list;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Test occurrence weights with byte value weights without weight groups list
	 */
	saved_list = byte_value_weights->weight_groups_list;
	byte_value_weights->weight_groups_list = NULL;

	result = libsigscan_scan_tree_get_pattern_offset_by_occurrence_weights(
	          scan_tree,
	          two_weights,
	          byte_value_weights,
	          &pattern_offset,
	          &error );

	byte_value_weights->weight_groups_list = saved_list;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Test similarity weights without offsets with invalid occurrence weights
	 */
	saved_list = one_weights->offset_groups_list;
	one_weights->offset_groups_list = NULL;

	result = libsigscan_scan_tree_get_pattern_offset_by_similarity_weights(
	          scan_tree,
	          empty_weights,
	          one_weights,
	          byte_value_weights,
	          &pattern_offset,
	          &error );

	one_weights->offset_groups_list = saved_list;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Test occurrence weights without offsets with invalid byte value weights
	 */
	saved_list = one_weights->offset_groups_list;
	one_weights->offset_groups_list = NULL;

	result = libsigscan_scan_tree_get_pattern_offset_by_occurrence_weights(
	          scan_tree,
	          empty_weights,
	          one_weights,
	          &pattern_offset,
	          &error );

	one_weights->offset_groups_list = saved_list;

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
	          &two_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_free(
	          &one_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_free(
	          &empty_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_pattern_weights_free(
	          &byte_value_weights,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_free(
	          &scan_tree,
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
	if( offset_value != NULL )
	{
		libcdata_array_set_entry_by_index(
		 offset_group->offsets_array,
		 0,
		 (intptr_t *) offset_value,
		 NULL );
	}
	if( two_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &two_weights,
		 NULL );
	}
	if( one_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &one_weights,
		 NULL );
	}
	if( empty_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &empty_weights,
		 NULL );
	}
	if( byte_value_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &byte_value_weights,
		 NULL );
	}
	if( scan_tree != NULL )
	{
		libsigscan_scan_tree_free(
		 &scan_tree,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_scan_tree_build function with memory allocations failing
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_build_memory_errors(
     void )
{
	libcdata_list_t *offsets_ignore_list            = NULL;
	libcdata_list_t *signatures_list                = NULL;
	libcdata_range_list_t *saved_range_list         = NULL;
	libcerror_error_t *error                        = NULL;
	libsigscan_scan_tree_node_t *scan_tree_node     = NULL;
	libsigscan_scan_tree_t *scan_tree               = NULL;
	libsigscan_signature_table_t *signature_table   = NULL;
	int number_of_signatures                        = 0;
	int result                                      = 0;

#if defined( HAVE_SIGSCAN_TEST_MEMORY )
	int test_number                                 = 0;
#endif

	/* Test signatures lists that result in different scan trees
	 */
	for( number_of_signatures = 1;
	     number_of_signatures <= 6;
	     number_of_signatures++ )
	{
		result = sigscan_test_scan_tree_create_signatures_list(
		          &signatures_list,
		          number_of_signatures );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		result = libsigscan_scan_tree_initialize(
		          &scan_tree,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

#if defined( HAVE_SIGSCAN_TEST_MEMORY )

		/* Test libsigscan_scan_tree_build with malloc failing for every allocation
		 */
		for( test_number = 0;
		     test_number < 4096;
		     test_number++ )
		{
			sigscan_test_malloc_attempts_before_fail = test_number;

			result = libsigscan_scan_tree_build(
			          scan_tree,
			          signatures_list,
			          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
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

			/* A scan tree cannot be reused after a failed build
			 */
			result = libsigscan_scan_tree_free(
			          &scan_tree,
			          &error );

			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 1 );

			SIGSCAN_TEST_ASSERT_IS_NULL(
			 "error",
			 error );

			result = libsigscan_scan_tree_initialize(
			          &scan_tree,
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

		result = libsigscan_scan_tree_free(
		          &scan_tree,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libcdata_list_free(
		          &signatures_list,
		          (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );
	}
	/* Test a scan tree without a pattern range list
	 */
	result = sigscan_test_scan_tree_create_signatures_list(
	          &signatures_list,
	          2 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libsigscan_scan_tree_initialize(
	          &scan_tree,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	saved_range_list              = scan_tree->pattern_range_list;
	scan_tree->pattern_range_list = NULL;

	result = libsigscan_scan_tree_build(
	          scan_tree,
	          signatures_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          &error );

	scan_tree->pattern_range_list = saved_range_list;

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scan_tree_free(
	          &scan_tree,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_free(
	          &signatures_list,
	          (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Build a node for signatures with 2 different pattern offsets
	 */
	result = sigscan_test_scan_tree_create_signatures_list(
	          &signatures_list,
	          8 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libcdata_list_initialize(
	          &offsets_ignore_list,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_table_initialize(
	          &signature_table,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_table_fill(
	          signature_table,
	          signatures_list,
	          offsets_ignore_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          24,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_initialize(
	          &scan_tree,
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
	     test_number < 65536;
	     test_number++ )
	{
		/* Test libsigscan_scan_tree_build_node with malloc failing
		 */
		sigscan_test_malloc_attempts_before_fail = test_number;

		result = libsigscan_scan_tree_build_node(
		          scan_tree,
		          signature_table,
		          offsets_ignore_list,
		          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
		          24,
		          &scan_tree_node,
		          0,
		          &error );

		if( sigscan_test_malloc_attempts_before_fail != -1 )
		{
			sigscan_test_malloc_attempts_before_fail = -1;

			break;
		}
		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "scan_tree_node",
		 scan_tree_node );

		SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
#else
	result = libsigscan_scan_tree_build_node(
	          scan_tree,
	          signature_table,
	          offsets_ignore_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          24,
	          &scan_tree_node,
	          0,
	          &error );

#endif /* defined( HAVE_SIGSCAN_TEST_MEMORY ) */

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_node_free(
	          &scan_tree_node,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_free(
	          &scan_tree,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_table_free(
	          &signature_table,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_free(
	          &offsets_ignore_list,
	          (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_offset_free,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_free(
	          &signatures_list,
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
#if defined( HAVE_SIGSCAN_TEST_MEMORY )
	sigscan_test_malloc_attempts_before_fail = -1;

#endif
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( scan_tree_node != NULL )
	{
		libsigscan_scan_tree_node_free(
		 &scan_tree_node,
		 NULL );
	}
	if( signature_table != NULL )
	{
		libsigscan_signature_table_free(
		 &signature_table,
		 NULL );
	}
	if( offsets_ignore_list != NULL )
	{
		libcdata_list_free(
		 &offsets_ignore_list,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_offset_free,
		 NULL );
	}
	if( scan_tree != NULL )
	{
		libsigscan_scan_tree_free(
		 &scan_tree,
		 NULL );
	}
	if( signatures_list != NULL )
	{
		libcdata_list_free(
		 &signatures_list,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
		 NULL );
	}
	return( 0 );
}

/* Tests the scan tree functions with corrupted lists
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_corrupt_lists(
     void )
{
	libcdata_list_element_t *element                = NULL;
	libcdata_list_element_t *previous_element       = NULL;
	libcdata_list_t *offsets_ignore_list            = NULL;
	libcdata_list_t *signatures_list                = NULL;
	libcerror_error_t *error                        = NULL;
	libsigscan_byte_value_group_t *byte_value_group = NULL;
	libsigscan_pattern_weights_t *pattern_weights   = NULL;
	libsigscan_scan_tree_t *scan_tree               = NULL;
	libsigscan_signature_table_t *signature_table   = NULL;
	int number_of_elements                          = 0;
	int result                                      = 0;

	result = sigscan_test_scan_tree_create_signatures_list(
	          &signatures_list,
	          3 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libcdata_list_initialize(
	          &offsets_ignore_list,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_table_initialize(
	          &signature_table,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_table_fill(
	          signature_table,
	          signatures_list,
	          offsets_ignore_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          8,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_initialize(
	          &scan_tree,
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

	/* Test a byte value group that cannot be retrieved by index
	 */
	result = libcdata_list_get_number_of_elements(
	          signature_table->byte_value_groups_list,
	          &number_of_elements,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_get_element_by_index(
	          signature_table->byte_value_groups_list,
	          number_of_elements - 1,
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

	result = libsigscan_scan_tree_fill_pattern_weights(
	          scan_tree,
	          signature_table,
	          pattern_weights,
	          pattern_weights,
	          pattern_weights,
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

	/* Test a signature group that cannot be retrieved by index, the byte value
	 * group of the last pattern offset has 3 signature groups
	 */
	result = libsigscan_signature_table_get_byte_value_group_by_index(
	          signature_table,
	          7,
	          &byte_value_group,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_get_number_of_elements(
	          byte_value_group->signature_groups_list,
	          &number_of_elements,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_get_element_by_index(
	          byte_value_group->signature_groups_list,
	          number_of_elements - 1,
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

	result = libsigscan_scan_tree_fill_pattern_weights(
	          scan_tree,
	          signature_table,
	          pattern_weights,
	          pattern_weights,
	          pattern_weights,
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

	result = libsigscan_scan_tree_free(
	          &scan_tree,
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
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_table_free(
	          &signature_table,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_free(
	          &offsets_ignore_list,
	          (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_offset_free,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_free(
	          &signatures_list,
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
	if( pattern_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &pattern_weights,
		 NULL );
	}
	if( scan_tree != NULL )
	{
		libsigscan_scan_tree_free(
		 &scan_tree,
		 NULL );
	}
	if( signature_table != NULL )
	{
		libsigscan_signature_table_free(
		 &signature_table,
		 NULL );
	}
	if( offsets_ignore_list != NULL )
	{
		libcdata_list_free(
		 &offsets_ignore_list,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_offset_free,
		 NULL );
	}
	if( signatures_list != NULL )
	{
		libcdata_list_free(
		 &signatures_list,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
		 NULL );
	}
	return( 0 );
}

/* Tests the pattern offset by weights functions with offset groups that
 * are not sorted by weight
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_get_pattern_offset_unsorted_weights(
     void )
{
	libcerror_error_t *error                      = NULL;
	libsigscan_offset_group_t *offset_group       = NULL;
	libsigscan_pattern_weights_t *pattern_weights = NULL;
	libsigscan_scan_tree_t *scan_tree             = NULL;
	off64_t pattern_offset                        = 0;
	int result                                    = 0;
	int test_number                               = 0;

	result = libsigscan_scan_tree_initialize(
	          &scan_tree,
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

	result = libsigscan_offset_group_initialize(
	          &offset_group,
	          5,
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
	          (intptr_t *) offset_group,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	offset_group = NULL;

	result = libsigscan_offset_group_initialize(
	          &offset_group,
	          2,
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
	          (intptr_t *) offset_group,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	offset_group = NULL;

	for( test_number = 0;
	     test_number < 3;
	     test_number++ )
	{
		result = sigscan_test_scan_tree_get_pattern_offset_by_weights(
		          test_number,
		          scan_tree,
		          pattern_weights,
		          pattern_weights,
		          pattern_weights,
		          &pattern_offset,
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

	result = libsigscan_scan_tree_free(
	          &scan_tree,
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
	if( offset_group != NULL )
	{
		libsigscan_offset_group_free(
		 &offset_group,
		 NULL );
	}
	if( pattern_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &pattern_weights,
		 NULL );
	}
	if( scan_tree != NULL )
	{
		libsigscan_scan_tree_free(
		 &scan_tree,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_scan_tree_get_pattern_offset_by_similarity_weights
 * function with offsets of equal occurrence weight
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_get_pattern_offset_equal_occurrence(
     void )
{
	libcerror_error_t *error                         = NULL;
	libsigscan_pattern_weights_t *byte_value_weights = NULL;
	libsigscan_pattern_weights_t *occurrence_weights = NULL;
	libsigscan_pattern_weights_t *similarity_weights = NULL;
	libsigscan_scan_tree_t *scan_tree                = NULL;
	off64_t pattern_offset                           = 0;
	int result                                       = 0;
	int test_number                                  = 0;

	result = libsigscan_scan_tree_initialize(
	          &scan_tree,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* The offset with the largest byte value weight is preferred, test number 2
	 * has a byte value weights list with a missing value after the first offset
	 */
	for( test_number = 0;
	     test_number < 3;
	     test_number++ )
	{
		result = libsigscan_pattern_weights_initialize(
		          &similarity_weights,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_pattern_weights_initialize(
		          &occurrence_weights,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_pattern_weights_initialize(
		          &byte_value_weights,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_pattern_weights_set_weight(
		          similarity_weights,
		          1,
		          2,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_pattern_weights_set_weight(
		          occurrence_weights,
		          1,
		          5,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_pattern_weights_set_weight(
		          similarity_weights,
		          3,
		          2,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_pattern_weights_set_weight(
		          occurrence_weights,
		          3,
		          5,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_pattern_weights_set_weight(
		          byte_value_weights,
		          1,
		          ( test_number == 1 ) ? 2 : 1,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		if( test_number < 2 )
		{
			result = libsigscan_pattern_weights_set_weight(
			          byte_value_weights,
			          3,
			          ( test_number == 1 ) ? 1 : 2,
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
			result = libcdata_list_append_value(
			          byte_value_weights->weight_groups_list,
			          NULL,
			          &error );

			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 1 );

			SIGSCAN_TEST_ASSERT_IS_NULL(
			 "error",
			 error );

		}
		result = libsigscan_scan_tree_get_pattern_offset_by_similarity_weights(
		          scan_tree,
		          similarity_weights,
		          occurrence_weights,
		          byte_value_weights,
		          &pattern_offset,
		          &error );

		if( test_number < 2 )
		{
			SIGSCAN_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 1 );

			SIGSCAN_TEST_ASSERT_IS_NULL(
			 "error",
			 error );

			SIGSCAN_TEST_ASSERT_EQUAL_INT64(
			 "pattern_offset",
			 (int64_t) pattern_offset,
			 (int64_t) ( ( test_number == 0 ) ? 3 : 1 ) );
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
		          &similarity_weights,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_pattern_weights_free(
		          &occurrence_weights,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_pattern_weights_free(
		          &byte_value_weights,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );
	}
	result = libsigscan_scan_tree_free(
	          &scan_tree,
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
	if( similarity_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &similarity_weights,
		 NULL );
	}
	if( occurrence_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &occurrence_weights,
		 NULL );
	}
	if( byte_value_weights != NULL )
	{
		libsigscan_pattern_weights_free(
		 &byte_value_weights,
		 NULL );
	}
	if( scan_tree != NULL )
	{
		libsigscan_scan_tree_free(
		 &scan_tree,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_scan_tree_build_node function with a byte value
 * group that contains a byte value twice
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_build_node_duplicate_byte_value(
     void )
{
	libcdata_list_t *offsets_ignore_list            = NULL;
	libcdata_list_t *signatures_list                = NULL;
	libcerror_error_t *error                        = NULL;
	libsigscan_byte_value_group_t *byte_value_group = NULL;
	libsigscan_scan_tree_node_t *scan_tree_node     = NULL;
	libsigscan_scan_tree_t *scan_tree               = NULL;
	libsigscan_signature_group_t *signature_group   = NULL;
	libsigscan_signature_t *signature               = NULL;
	libsigscan_signature_table_t *signature_table   = NULL;
	uint8_t byte_value                              = 0;
	int byte_value_group_index                      = 0;
	int number_of_byte_value_groups                 = 0;
	int result                                      = 0;

	result = sigscan_test_scan_tree_create_signatures_list(
	          &signatures_list,
	          1 );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = libcdata_list_initialize(
	          &offsets_ignore_list,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_table_initialize(
	          &signature_table,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_table_fill(
	          signature_table,
	          signatures_list,
	          offsets_ignore_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          8,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_initialize(
	          &scan_tree,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_get_value_by_index(
	          signatures_list,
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

	result = libsigscan_signature_table_get_number_of_byte_value_groups(
	          signature_table,
	          &number_of_byte_value_groups,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	for( byte_value_group_index = 0;
	     byte_value_group_index < number_of_byte_value_groups;
	     byte_value_group_index++ )
	{
		result = libsigscan_signature_table_get_byte_value_group_by_index(
		          signature_table,
		          byte_value_group_index,
		          &byte_value_group,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		byte_value = signature->pattern[ byte_value_group->pattern_offset ];

		result = libsigscan_signature_group_initialize(
		          &signature_group,
		          byte_value,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libsigscan_signature_group_append_signature(
		          signature_group,
		          signature,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		result = libcdata_list_append_value(
		          byte_value_group->signature_groups_list,
		          (intptr_t *) signature_group,
		          &error );

		SIGSCAN_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		SIGSCAN_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		signature_group = NULL;
	}
	result = libsigscan_scan_tree_build_node(
	          scan_tree,
	          signature_table,
	          offsets_ignore_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          8,
	          &scan_tree_node,
	          0,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_tree_node",
	 scan_tree_node );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = libsigscan_scan_tree_free(
	          &scan_tree,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_table_free(
	          &signature_table,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_free(
	          &offsets_ignore_list,
	          (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_offset_free,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_free(
	          &signatures_list,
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
	if( signature_group != NULL )
	{
		libsigscan_signature_group_free(
		 &signature_group,
		 NULL );
	}
	if( scan_tree_node != NULL )
	{
		libsigscan_scan_tree_node_free(
		 &scan_tree_node,
		 NULL );
	}
	if( scan_tree != NULL )
	{
		libsigscan_scan_tree_free(
		 &scan_tree,
		 NULL );
	}
	if( signature_table != NULL )
	{
		libsigscan_signature_table_free(
		 &signature_table,
		 NULL );
	}
	if( offsets_ignore_list != NULL )
	{
		libcdata_list_free(
		 &offsets_ignore_list,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_offset_free,
		 NULL );
	}
	if( signatures_list != NULL )
	{
		libcdata_list_free(
		 &signatures_list,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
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
#if defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT )
#if !defined( __BORLANDC__ ) || ( __BORLANDC__ >= 0x0560 )

	libcdata_list_t *signatures_list  = NULL;
	libcerror_error_t *error          = NULL;
	libsigscan_scan_tree_t *scan_tree = NULL;
	libsigscan_signature_t *signature = NULL;
	int result                        = 0;

#endif /* !defined( __BORLANDC__ ) || ( __BORLANDC__ >= 0x0560 ) */
#endif /* defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT ) */

	SIGSCAN_TEST_UNREFERENCED_PARAMETER( argc )
	SIGSCAN_TEST_UNREFERENCED_PARAMETER( argv )

#if defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT )

	SIGSCAN_TEST_RUN(
	 "libsigscan_scan_tree pattern offset unsorted weights",
	 sigscan_test_scan_tree_get_pattern_offset_unsorted_weights );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scan_tree pattern offset equal occurrence",
	 sigscan_test_scan_tree_get_pattern_offset_equal_occurrence );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scan_tree_build_node duplicate byte value",
	 sigscan_test_scan_tree_build_node_duplicate_byte_value );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scan_tree corrupt lists",
	 sigscan_test_scan_tree_corrupt_lists );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scan_tree_initialize",
	 sigscan_test_scan_tree_initialize );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scan_tree_free",
	 sigscan_test_scan_tree_free );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scan_tree_build_node",
	 sigscan_test_scan_tree_build_node );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scan_tree_build",
	 sigscan_test_scan_tree_build );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scan_tree_fill_pattern_weights",
	 sigscan_test_scan_tree_fill_pattern_weights );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scan_tree_fill_range_list",
	 sigscan_test_scan_tree_fill_range_list );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scan_tree signature table errors",
	 sigscan_test_scan_tree_signature_table_errors );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scan_tree_get_pattern_offset errors",
	 sigscan_test_scan_tree_get_pattern_offset_errors );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scan_tree number of signatures errors",
	 sigscan_test_scan_tree_number_of_signatures_errors );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scan_tree_build memory errors",
	 sigscan_test_scan_tree_build_memory_errors );

#if !defined( __BORLANDC__ ) || ( __BORLANDC__ >= 0x0560 )

	/* Initialize scan_tree for tests
	 */
	result = libsigscan_scan_tree_initialize(
	          &scan_tree,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_tree",
	 scan_tree );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libcdata_list_initialize(
	          &signatures_list,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "signatures_list",
	 signatures_list );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_initialize(
	          &signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "signature",
	 signature );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_set(
	          signature,
	          "test",
	          4,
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

	result = libcdata_list_append_value(
	          signatures_list,
	          (intptr_t *) signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	signature = NULL;

	result = libsigscan_scan_tree_build(
	          scan_tree,
	          signatures_list,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	SIGSCAN_TEST_RUN_WITH_ARGS(
	 "libsigscan_scan_tree_get_pattern_offset_by_byte_value_weights",
	 sigscan_test_scan_tree_get_pattern_offset_by_byte_value_weights,
	 scan_tree );

	SIGSCAN_TEST_RUN_WITH_ARGS(
	 "libsigscan_scan_tree_get_pattern_offset_by_occurrence_weights",
	 sigscan_test_scan_tree_get_pattern_offset_by_occurrence_weights,
	 scan_tree );

	SIGSCAN_TEST_RUN_WITH_ARGS(
	 "libsigscan_scan_tree_get_pattern_offset_by_similarity_weights",
	 sigscan_test_scan_tree_get_pattern_offset_by_similarity_weights,
	 scan_tree );

	SIGSCAN_TEST_RUN_WITH_ARGS(
	 "libsigscan_scan_tree_get_most_significant_pattern_offset",
	 sigscan_test_scan_tree_get_most_significant_pattern_offset,
	 scan_tree );

	SIGSCAN_TEST_RUN_WITH_ARGS(
	 "libsigscan_scan_tree_get_spanning_range",
	 sigscan_test_scan_tree_get_spanning_range,
	 scan_tree );

	/* Clean up
	 */
	result = libcdata_list_free(
	          &signatures_list,
	          (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "signatures_list",
	 signatures_list );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_free(
	          &scan_tree,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_tree",
	 scan_tree );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

#endif /* !defined( __BORLANDC__ ) || ( __BORLANDC__ >= 0x0560 ) */
#endif /* defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT ) */

	return( EXIT_SUCCESS );

#if defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT )

on_error:
#if !defined( __BORLANDC__ ) || ( __BORLANDC__ >= 0x0560 )
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( signature != NULL )
	{
		libsigscan_signature_free(
		 &signature,
		 NULL );
	}
	if( signatures_list != NULL )
	{
		libcdata_list_free(
		 &signatures_list,
		 (int (*)(intptr_t **, libcerror_error_t **)) &libsigscan_signature_free,
		 NULL );
	}
	if( scan_tree != NULL )
	{
		libsigscan_scan_tree_free(
		 &scan_tree,
		 NULL );
	}
#endif /* !defined( __BORLANDC__ ) || ( __BORLANDC__ >= 0x0560 ) */

	return( EXIT_FAILURE );

#endif /* defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT ) */
}

