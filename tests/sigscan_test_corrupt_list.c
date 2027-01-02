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

#include <common.h>
#include <types.h>

#include "sigscan_test_corrupt_list.h"
#include "sigscan_test_libcdata.h"
#include "sigscan_test_libcerror.h"

/* Removes the link from a list element to its next element, while the number
 * of elements of the list remains unchanged, so that freeing the list fails
 * The elements that follow are not freed with the list and must be freed with
 * sigscan_test_corrupt_list_free_orphaned_elements
 * Returns 1 if successful or -1 on error
 */
int sigscan_test_corrupt_list_after_element(
     libcdata_list_element_t *element,
     libcdata_list_element_t **orphaned_element,
     libcerror_error_t **error )
{
	if( libcdata_list_element_get_next_element(
	     element,
	     orphaned_element,
	     error ) != 1 )
	{
		return( -1 );
	}
	if( libcdata_list_element_set_next_element(
	     element,
	     NULL,
	     error ) != 1 )
	{
		return( -1 );
	}
	return( 1 );
}

/* Frees a list element that was orphaned and the elements that follow it
 * Returns 1 if successful or -1 on error
 */
int sigscan_test_corrupt_list_free_orphaned_elements(
     libcdata_list_element_t **orphaned_element,
     int (*value_free_function)(
            intptr_t **value,
            libcerror_error_t **error ),
     libcerror_error_t **error )
{
	libcdata_list_element_t *next_element = NULL;

	while( *orphaned_element != NULL )
	{
		if( libcdata_list_element_get_next_element(
		     *orphaned_element,
		     &next_element,
		     error ) != 1 )
		{
			return( -1 );
		}
		if( libcdata_list_element_set_elements(
		     *orphaned_element,
		     NULL,
		     NULL,
		     error ) != 1 )
		{
			return( -1 );
		}
		if( libcdata_list_element_free(
		     orphaned_element,
		     value_free_function,
		     error ) != 1 )
		{
			return( -1 );
		}
		*orphaned_element = next_element;
	}
	return( 1 );
}

