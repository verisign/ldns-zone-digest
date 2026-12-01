#include <unistd.h>
#include <stdlib.h>
#include <err.h>
#include <ldns/ldns.h>

#include "ldns-zone-digest.h"
#include "simple.h"


scheme *
simple_new(uint8_t opt_scheme)
{
	scheme *s;
	assert(1 == opt_scheme);
	s = calloc(1, sizeof(*s));
	assert(s);
	s->scheme = opt_scheme;
	s->add = simple_add_rr;
	s->del = simple_del_rr;
	s->find = simple_find_rrs;
	s->calc = simple_calc_digest;
	s->iter = simple_iterate;
	s->free = simple_free;
	s->data = ldns_rr_list_new();
	assert(s->data);
	return s;
}

/*
 * Add an RR to the zone data
 *
 */
int
simple_add_rr(const scheme *s, const ldns_rr * rr)
{
	ldns_rr_list *rrlist = (ldns_rr_list *)s->data;
	ldns_rr_list_push_rr(rrlist, rr);
	return 0;
}

/*
 * Remove an RR from the zone data
 *
 */
int
simple_del_rr(const scheme *s, const ldns_rr * find)
{
	ldns_rr_list *rrlist = (ldns_rr_list *)s->data;
	unsigned int i;
	for (i = 0; i < ldns_rr_list_rr_count(rrlist); i++) {
		ldns_rr *rr = ldns_rr_list_rr(rrlist, i);
		if (ldns_rr_compare(rr, find) == 0) {
			zonemd_remove_rr_from_rrlist(rrlist, rr, i);
			return 0;
		}
	}
	return 1;	/* not found */
}

/*
 * Find RRs matching the given owner name and type
 * If 'type' is RRISG then signatures of type 'covered' are removed.
 *
 * Caller responsible for freeing returned ldns_rr_list.
 */
ldns_rr_list *
simple_find_rrs(const scheme *s, const ldns_rdf *owner, ldns_rr_type type, ldns_rr_type covered)
{
	ldns_rr_list *ret = ldns_rr_list_new();
	ldns_rr_list *rrlist = (ldns_rr_list *)s->data;
	unsigned int i;
	for (i = 0; i < ldns_rr_list_rr_count(rrlist); i++) {
		ldns_rr *rr = 0;
		rr = ldns_rr_list_rr(rrlist, i);
		if (ldns_rr_get_type(rr) != type)
			continue;
		if (type == LDNS_RR_TYPE_RRSIG && my_typecovered(rr) != covered)
			continue;
		if (ldns_dname_compare(ldns_rr_owner(rr), owner) != 0)
			continue;
		ldns_rr_list_push_rr(ret, rr);
	}
	return ret;
}

/*
 * Iterate over ALL RRs in the zone.
 */
void
simple_iterate(const scheme *s, const scheme_iterate_cb cb, const void *cb_data)
{
	unsigned int i;
	ldns_rr_list *rrlist = s->data;
	ldns_rr_list_sort(rrlist);
	for (i = 0; i < ldns_rr_list_rr_count(rrlist); i++) {
		cb(ldns_rr_list_rr(rrlist, i), cb_data);
	}
}

/*
 * scheme_calc_digest()
 *
 * Calculate a digest over the zone.
 */
void
simple_calc_digest(const scheme *s, const EVP_MD * md, unsigned char *buf, const char *opt_nonce)
{
	EVP_MD_CTX *ctx;
	ctx = EVP_MD_CTX_create();
	assert(ctx);
	if (!EVP_DigestInit(ctx, md))
		errx(1, "%s(%d): Digest init failed", __FILE__, __LINE__);
	if (opt_nonce)
		if (!EVP_DigestUpdate(ctx, opt_nonce, strlen(opt_nonce)))
			errx(1, "%s(%d): Digest update failed", __FILE__, __LINE__);
	zonemd_rrlist_digest(s->data, ctx);
	if (!EVP_DigestFinal_ex(ctx, buf, 0))
		errx(1, "%s(%d): Digest final failed", __FILE__, __LINE__);
	EVP_MD_CTX_destroy(ctx);
}

/*
 * Free data associated with the data structure
 */
void
simple_free(scheme *s)
{
	assert(s->data);
	ldns_rr_list_deep_free(s->data);
	memset(s, 0, sizeof(*s));
	free(s);
}
