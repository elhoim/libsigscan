/*
 * Library scan_tree_node type test program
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

#include "sigscan_test_libcerror.h"
#include "sigscan_test_libsigscan.h"
#include "sigscan_test_macros.h"
#include "sigscan_test_memory.h"
#include "sigscan_test_unused.h"

#include "../libsigscan/libsigscan_definitions.h"
#include "../libsigscan/libsigscan_scan_object.h"
#include "../libsigscan/libsigscan_scan_tree_node.h"
#include "../libsigscan/libsigscan_signature.h"

#if defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT )

/* Tests the libsigscan_scan_tree_node_initialize function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_node_initialize(
     void )
{
	libcerror_error_t *error                    = NULL;
	libsigscan_scan_tree_node_t *scan_tree_node = NULL;
	int result                                  = 0;

#if defined( HAVE_SIGSCAN_TEST_MEMORY )
	int number_of_malloc_fail_tests             = 1;
	int number_of_memset_fail_tests             = 1;
	int test_number                             = 0;
#endif

	/* Test regular cases
	 */
	result = libsigscan_scan_tree_node_initialize(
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

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_tree_node",
	 scan_tree_node );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libsigscan_scan_tree_node_initialize(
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

	result = libsigscan_scan_tree_node_initialize(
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

#if defined( HAVE_SIGSCAN_TEST_MEMORY )

	for( test_number = 0;
	     test_number < number_of_malloc_fail_tests;
	     test_number++ )
	{
		/* Test libsigscan_scan_tree_node_initialize with malloc failing
		 */
		sigscan_test_malloc_attempts_before_fail = test_number;

		result = libsigscan_scan_tree_node_initialize(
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
	for( test_number = 0;
	     test_number < number_of_memset_fail_tests;
	     test_number++ )
	{
		/* Test libsigscan_scan_tree_node_initialize with memset failing
		 */
		sigscan_test_memset_attempts_before_fail = test_number;

		result = libsigscan_scan_tree_node_initialize(
		          &scan_tree_node,
		          0,
		          &error );

		if( sigscan_test_memset_attempts_before_fail != -1 )
		{
			sigscan_test_memset_attempts_before_fail = -1;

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
	return( 0 );
}

/* Tests the libsigscan_scan_tree_node_free function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_node_free(
     void )
{
	libcerror_error_t *error = NULL;
	int result               = 0;

	/* Test error cases
	 */
	result = libsigscan_scan_tree_node_free(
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

/* Tests the libsigscan_scan_tree_node_set_byte_value function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_node_set_byte_value(
     void )
{
	libcerror_error_t *error                    = NULL;
	libsigscan_scan_object_t *scan_object       = NULL;
	libsigscan_scan_tree_node_t *scan_tree_node = NULL;
	libsigscan_signature_t *signature           = NULL;
	int result                                  = 0;

	/* Initialize test
	 */
	result = libsigscan_scan_tree_node_initialize(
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

	result = libsigscan_scan_object_initialize(
	          &scan_object,
	          LIBSIGSCAN_SCAN_OBJECT_TYPE_SIGNATURE,
	          (intptr_t *) signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_object",
	 scan_object );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libsigscan_scan_tree_node_set_byte_value(
	          scan_tree_node,
	          'A',
	          scan_object,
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
	result = libsigscan_scan_tree_node_set_byte_value(
	          NULL,
	          'A',
	          scan_object,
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

	result = libsigscan_scan_tree_node_set_byte_value(
	          scan_tree_node,
	          'A',
	          scan_object,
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

	result = libsigscan_scan_tree_node_set_byte_value(
	          scan_tree_node,
	          'B',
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
	scan_object = NULL;

	result = libsigscan_scan_tree_node_free(
	          &scan_tree_node,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_tree_node",
	 scan_tree_node );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_free(
	          &signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "signature",
	 signature );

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
	if( scan_tree_node != NULL )
	{
		libsigscan_scan_tree_node_free(
		 &scan_tree_node,
		 NULL );
	}
	if( scan_object != NULL )
	{
		libsigscan_scan_object_free(
		 &scan_object,
		 NULL );
	}
	if( signature != NULL )
	{
		libsigscan_signature_free(
		 &signature,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_scan_tree_node_set_default_value function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_node_set_default_value(
     void )
{
	libcerror_error_t *error                    = NULL;
	libsigscan_scan_object_t *scan_object       = NULL;
	libsigscan_scan_tree_node_t *scan_tree_node = NULL;
	libsigscan_signature_t *signature           = NULL;
	int result                                  = 0;

	/* Initialize test
	 */
	result = libsigscan_scan_tree_node_initialize(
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

	result = libsigscan_scan_object_initialize(
	          &scan_object,
	          LIBSIGSCAN_SCAN_OBJECT_TYPE_SIGNATURE,
	          (intptr_t *) signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_object",
	 scan_object );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases before setting default value
	 */
	result = libsigscan_scan_tree_node_set_default_value(
	          NULL,
	          scan_object,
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

	result = libsigscan_scan_tree_node_set_default_value(
	          scan_tree_node,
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

	/* Test regular cases
	 */
	result = libsigscan_scan_tree_node_set_default_value(
	          scan_tree_node,
	          scan_object,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test setting default value when already set
	 */
	result = libsigscan_scan_tree_node_set_default_value(
	          scan_tree_node,
	          scan_object,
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
	scan_object = NULL;

	result = libsigscan_scan_tree_node_free(
	          &scan_tree_node,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_tree_node",
	 scan_tree_node );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_free(
	          &signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "signature",
	 signature );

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
	if( scan_tree_node != NULL )
	{
		libsigscan_scan_tree_node_free(
		 &scan_tree_node,
		 NULL );
	}
	if( scan_object != NULL )
	{
		libsigscan_scan_object_free(
		 &scan_object,
		 NULL );
	}
	if( signature != NULL )
	{
		libsigscan_signature_free(
		 &signature,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_scan_tree_node_get_scan_object function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_node_get_scan_object(
     void )
{
	libcerror_error_t *error                    = NULL;
	libsigscan_scan_object_t *byte_scan_object  = NULL;
	libsigscan_scan_object_t *def_scan_object   = NULL;
	libsigscan_scan_object_t *scan_object       = NULL;
	libsigscan_scan_tree_node_t *scan_tree_node = NULL;
	libsigscan_signature_t *signature           = NULL;
	int result                                  = 0;

	/* Initialize test
	 */
	result = libsigscan_scan_tree_node_initialize(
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

	/* Test when no scan objects are set
	 */
	result = libsigscan_scan_tree_node_get_scan_object(
	          scan_tree_node,
	          'A',
	          &scan_object,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_object",
	 scan_object );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Set byte value scan object and default scan object
	 */
	result = libsigscan_scan_object_initialize(
	          &byte_scan_object,
	          LIBSIGSCAN_SCAN_OBJECT_TYPE_SIGNATURE,
	          (intptr_t *) signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_node_set_byte_value(
	          scan_tree_node,
	          'A',
	          byte_scan_object,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	byte_scan_object = NULL;

	result = libsigscan_scan_object_initialize(
	          &def_scan_object,
	          LIBSIGSCAN_SCAN_OBJECT_TYPE_SIGNATURE,
	          (intptr_t *) signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_node_set_default_value(
	          scan_tree_node,
	          def_scan_object,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	def_scan_object = NULL;

	/* Test regular cases
	 */
	result = libsigscan_scan_tree_node_get_scan_object(
	          scan_tree_node,
	          'A',
	          &scan_object,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_object",
	 scan_object );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_node_get_scan_object(
	          scan_tree_node,
	          'B',
	          &scan_object,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_object",
	 scan_object );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libsigscan_scan_tree_node_get_scan_object(
	          NULL,
	          'A',
	          &scan_object,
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

	result = libsigscan_scan_tree_node_get_scan_object(
	          scan_tree_node,
	          'A',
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
	result = libsigscan_scan_tree_node_free(
	          &scan_tree_node,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "scan_tree_node",
	 scan_tree_node );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_free(
	          &signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "signature",
	 signature );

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
	if( byte_scan_object != NULL )
	{
		libsigscan_scan_object_free(
		 &byte_scan_object,
		 NULL );
	}
	if( def_scan_object != NULL )
	{
		libsigscan_scan_object_free(
		 &def_scan_object,
		 NULL );
	}
	if( scan_tree_node != NULL )
	{
		libsigscan_scan_tree_node_free(
		 &scan_tree_node,
		 NULL );
	}
	if( signature != NULL )
	{
		libsigscan_signature_free(
		 &signature,
		 NULL );
	}
	return( 0 );
}

static const uint8_t sigscan_test_scan_tree_node_buffer[ 16 ] = {
	'p', 'a', 't', 't', 'e', 'r', 'n', '1',
	'p', 'X', 't', 't', 'e', 'r', 'n', '2' };

/* Tests the libsigscan_scan_tree_node_scan_buffer function
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_node_scan_buffer(
     void )
{
	libcerror_error_t *error                      = NULL;
	libsigscan_scan_object_t *scan_object         = NULL;
	libsigscan_scan_object_t *sub_scan_object     = NULL;
	libsigscan_scan_tree_node_t *default_sub_node = NULL;
	libsigscan_scan_tree_node_t *root_node        = NULL;
	libsigscan_scan_tree_node_t *sub_node         = NULL;
	libsigscan_signature_t *signature1            = NULL;
	libsigscan_signature_t *signature2            = NULL;
	const uint8_t *buffer                         = sigscan_test_scan_tree_node_buffer;
	int result                                    = 0;

	/* Initialize signatures and a nested scan tree node structure
	 */
	result = libsigscan_signature_initialize(
	          &signature1,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_set(
	          signature1,
	          "sig1",
	          4,
	          0,
	          (uint8_t *) "pattern1",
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

	result = libsigscan_signature_initialize(
	          &signature2,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_set(
	          signature2,
	          "sig2",
	          4,
	          0,
	          (uint8_t *) "pX",
	          2,
	          LIBSIGSCAN_SIGNATURE_FLAG_OFFSET_RELATIVE_FROM_START,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_node_initialize(
	          &root_node,
	          0,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_node_initialize(
	          &sub_node,
	          1,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_node_initialize(
	          &default_sub_node,
	          1,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* default_sub_node matches 'X' -> signature2
	 */
	result = libsigscan_scan_object_initialize(
	          &sub_scan_object,
	          LIBSIGSCAN_SCAN_OBJECT_TYPE_SIGNATURE,
	          (intptr_t *) signature2,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_node_set_byte_value(
	          default_sub_node,
	          'X',
	          sub_scan_object,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	sub_scan_object = NULL;

	/* sub_node matches 'a' -> signature1, default -> default_sub_node
	 */
	result = libsigscan_scan_object_initialize(
	          &sub_scan_object,
	          LIBSIGSCAN_SCAN_OBJECT_TYPE_SIGNATURE,
	          (intptr_t *) signature1,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_node_set_byte_value(
	          sub_node,
	          'a',
	          sub_scan_object,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	sub_scan_object = NULL;

	/* Also set 'X' -> signature1 on sub_node so signature1 mismatch falls back to default_sub_node
	 */
	result = libsigscan_scan_object_initialize(
	          &sub_scan_object,
	          LIBSIGSCAN_SCAN_OBJECT_TYPE_SIGNATURE,
	          (intptr_t *) signature1,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_node_set_byte_value(
	          sub_node,
	          'X',
	          sub_scan_object,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	sub_scan_object = NULL;

	result = libsigscan_scan_object_initialize(
	          &sub_scan_object,
	          LIBSIGSCAN_SCAN_OBJECT_TYPE_SCAN_TREE_NODE,
	          (intptr_t *) default_sub_node,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	default_sub_node = NULL;

	result = libsigscan_scan_tree_node_set_default_value(
	          sub_node,
	          sub_scan_object,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	sub_scan_object = NULL;

	/* root_node matches 'p' -> sub_node
	 */
	result = libsigscan_scan_object_initialize(
	          &sub_scan_object,
	          LIBSIGSCAN_SCAN_OBJECT_TYPE_SCAN_TREE_NODE,
	          (intptr_t *) sub_node,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	sub_node = NULL;

	result = libsigscan_scan_tree_node_set_byte_value(
	          root_node,
	          'p',
	          sub_scan_object,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	sub_scan_object = NULL;

	/* Test regular cases: matching signature1 via nested node
	 */
	result = libsigscan_scan_tree_node_scan_buffer(
	          root_node,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          0,
	          16,
	          buffer,
	          16,
	          0,
	          &scan_object,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_object",
	 scan_object );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test fallback from mismatched byte-value signature to default scan tree node
	 */
	result = libsigscan_scan_tree_node_scan_buffer(
	          root_node,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          0,
	          8,
	          &( buffer[ 8 ] ),
	          8,
	          0,
	          &scan_object,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NOT_NULL(
	 "scan_object",
	 scan_object );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test non-matching buffer
	 */
	result = libsigscan_scan_tree_node_scan_buffer(
	          root_node,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          0,
	          16,
	          buffer,
	          16,
	          1,
	          &scan_object,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test scan offset exceeding data_size (falls back to default_scan_object)
	 */
	result = libsigscan_scan_tree_node_scan_buffer(
	          root_node,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          0,
	          1,
	          buffer,
	          1,
	          0,
	          &scan_object,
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
	result = libsigscan_scan_tree_node_scan_buffer(
	          NULL,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          0,
	          16,
	          buffer,
	          16,
	          0,
	          &scan_object,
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

	result = libsigscan_scan_tree_node_scan_buffer(
	          root_node,
	          -1,
	          0,
	          16,
	          buffer,
	          16,
	          0,
	          &scan_object,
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

	result = libsigscan_scan_tree_node_scan_buffer(
	          root_node,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          -1,
	          16,
	          buffer,
	          16,
	          0,
	          &scan_object,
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

	result = libsigscan_scan_tree_node_scan_buffer(
	          root_node,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          16,
	          16,
	          buffer,
	          16,
	          0,
	          &scan_object,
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

	result = libsigscan_scan_tree_node_scan_buffer(
	          root_node,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          0,
	          16,
	          NULL,
	          16,
	          0,
	          &scan_object,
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

	result = libsigscan_scan_tree_node_scan_buffer(
	          root_node,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          0,
	          16,
	          buffer,
	          (size_t) SSIZE_MAX + 1,
	          0,
	          &scan_object,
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

	result = libsigscan_scan_tree_node_scan_buffer(
	          root_node,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          0,
	          16,
	          buffer,
	          16,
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

	/* Test buffer_offset >= buffer_size
	 */
	result = libsigscan_scan_tree_node_scan_buffer(
	          root_node,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          0,
	          16,
	          buffer,
	          16,
	          16,
	          &scan_object,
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

	/* Test scan_offset >= buffer_size while scan_offset < data_size
	 */
	result = libsigscan_scan_tree_node_scan_buffer(
	          root_node,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          0,
	          16,
	          buffer,
	          1,
	          0,
	          &scan_object,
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
	result = libsigscan_scan_tree_node_free(
	          &root_node,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "root_node",
	 root_node );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_free(
	          &signature2,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "signature2",
	 signature2 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_signature_free(
	          &signature1,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "signature1",
	 signature1 );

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
	if( sub_scan_object != NULL )
	{
		libsigscan_scan_object_free(
		 &sub_scan_object,
		 NULL );
	}
	if( default_sub_node != NULL )
	{
		libsigscan_scan_tree_node_free(
		 &default_sub_node,
		 NULL );
	}
	if( sub_node != NULL )
	{
		libsigscan_scan_tree_node_free(
		 &sub_node,
		 NULL );
	}
	if( root_node != NULL )
	{
		libsigscan_scan_tree_node_free(
		 &root_node,
		 NULL );
	}
	if( signature2 != NULL )
	{
		libsigscan_signature_free(
		 &signature2,
		 NULL );
	}
	if( signature1 != NULL )
	{
		libsigscan_signature_free(
		 &signature1,
		 NULL );
	}
	return( 0 );
}

/* Tests the libsigscan_scan_tree_node_scan_buffer function
 * with a bound signature that exceeds the buffer
 * Returns 1 if successful or 0 if not
 */
int sigscan_test_scan_tree_node_scan_buffer_signature_error(
     void )
{
	uint8_t buffer[ 4 ] = {
		'p', 'a', 't', 't' };

	libcerror_error_t *error                    = NULL;
	libsigscan_scan_object_t *scan_object       = NULL;
	libsigscan_scan_object_t *result_object     = NULL;
	libsigscan_scan_tree_node_t *scan_tree_node = NULL;
	libsigscan_signature_t *signature           = NULL;
	int result                                  = 0;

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

	result = libsigscan_scan_tree_node_initialize(
	          &scan_tree_node,
	          0,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_object_initialize(
	          &scan_object,
	          LIBSIGSCAN_SCAN_OBJECT_TYPE_SIGNATURE,
	          (intptr_t *) signature,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libsigscan_scan_tree_node_set_byte_value(
	          scan_tree_node,
	          'p',
	          scan_object,
	          &error );

	SIGSCAN_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	SIGSCAN_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	scan_object = NULL;

	result = libsigscan_scan_tree_node_scan_buffer(
	          scan_tree_node,
	          LIBSIGSCAN_PATTERN_OFFSET_MODE_BOUND_TO_START,
	          0,
	          16,
	          buffer,
	          4,
	          0,
	          &result_object,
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

	result = libsigscan_signature_free(
	          &signature,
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
	if( scan_object != NULL )
	{
		libsigscan_scan_object_free(
		 &scan_object,
		 NULL );
	}
	if( scan_tree_node != NULL )
	{
		libsigscan_scan_tree_node_free(
		 &scan_tree_node,
		 NULL );
	}
	if( signature != NULL )
	{
		libsigscan_signature_free(
		 &signature,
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
	 "libsigscan_scan_tree_node_scan_buffer signature error",
	 sigscan_test_scan_tree_node_scan_buffer_signature_error );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scan_tree_node_initialize",
	 sigscan_test_scan_tree_node_initialize );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scan_tree_node_free",
	 sigscan_test_scan_tree_node_free );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scan_tree_node_set_byte_value",
	 sigscan_test_scan_tree_node_set_byte_value );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scan_tree_node_set_default_value",
	 sigscan_test_scan_tree_node_set_default_value );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scan_tree_node_get_scan_object",
	 sigscan_test_scan_tree_node_get_scan_object );

	SIGSCAN_TEST_RUN(
	 "libsigscan_scan_tree_node_scan_buffer",
	 sigscan_test_scan_tree_node_scan_buffer );

#endif /* defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT ) */

	return( EXIT_SUCCESS );

#if defined( __GNUC__ ) && !defined( LIBSIGSCAN_DLL_IMPORT )

on_error:
	return( EXIT_FAILURE );

#endif
}
