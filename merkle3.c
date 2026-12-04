#define _GNU_SOURCE

#include <unistd.h>
#include <stdlib.h>
#include <err.h>
#include <ldns/ldns.h>

#include "ldns-zone-digest.h"
#include "merkle3.h"
#include "hashtbl.h"

typedef struct _merkle3_node
{
	char branch_str[128];
	unsigned int depth;
	unsigned int branch;			// towards parent
	unsigned char **rrset_digests;
	unsigned int rrset_digests_len;		// how many are in use
	unsigned int rrset_digests_cap;		// how many are allocated in memory
	struct _merkle3_node *parent;		// not used currently
	struct _merkle3_node **kids;
	unsigned char digest[EVP_MAX_MD_SIZE];
	bool dirty;
} merkle3_node;

unsigned int merkle3_tree_width = 256;
unsigned int merkle3_tree_depth = 2;

#if ZONEMD_SAVE_LEAF_COUNTS
FILE *save_leaf_counts = 0;
#endif

hashtbl *rrsets = 0;


/* ============================================================================== */

static void
merkle3_digest_rrset(const scheme *s, ldns_rr_list *rrset, unsigned char *digest)
{
	EVP_MD_CTX *ctx = EVP_MD_CTX_create();
	assert(ctx);
	if (!EVP_DigestInit(ctx, s->md))
		errx(1, "%s(%d): Digest init failed", __FILE__, __LINE__);
	zonemd_rrlist_digest(rrset, ctx);
	if (!EVP_DigestFinal_ex(ctx, digest, 0))
		errx(1, "%s(%d): Digest final failed", __FILE__, __LINE__);
	EVP_MD_CTX_destroy(ctx);
}

/*
 * merkle3_add_rrset()
 *
 * Add an RRSet to the Merkle Tree
 */
static void
merkle3_add_rrset(const scheme *s, ldns_rr_list *rrset)
{
	unsigned char digest[EVP_MAX_MD_SIZE];
	merkle3_digest_rrset(s, rrset, digest);
	unsigned char branch;

	/*
	 * Don't include apex ZONEMD records in the Merkle structure.
	 * XXX apex check not implemented yet.
	 */
	assert(ldns_rr_list_rr_count(rrset) > 0);
	if (ldns_rr_get_type(ldns_rr_list_rr(rrset, 0)) == LDNS_RR_TYPE_ZONEMD)
		return;

	merkle3_node *node = s->data;           /* root node */
	node->dirty = true;
	if (node->kids == 0) {
		node->kids = calloc(merkle3_tree_width, sizeof(*node->kids));
		assert(node->kids);
	}

	branch = digest[0];
	if (node->kids[branch] == 0) {
		node->kids[branch] = calloc(1, sizeof(*node));
		assert(node->kids[branch]);
		node->kids[branch]->branch = branch;
		node->kids[branch]->depth = 1;
	}
	node = node->kids[branch];      /* level-1 node */
	node->dirty = true;

	if (node->kids == 0) {
		node->kids = calloc(merkle3_tree_width, sizeof(*node->kids));
		assert(node->kids);
	}

	branch = digest[1];
	if (node->kids[branch] == 0) {
		node->kids[branch] = calloc(1, sizeof(*node));
		assert(node->kids[branch]);
		node->kids[branch]->branch = branch;
		node->kids[branch]->depth = 2;
	}
	node = node->kids[branch];      /* level-2 node */
	node->dirty = true;

	if (node->rrset_digests_len == node->rrset_digests_cap) {
		/* list is full (or empty), make room */
		node->rrset_digests_cap = node->rrset_digests_cap ? node->rrset_digests_cap << 1 : 4;
		node->rrset_digests = reallocarray(node->rrset_digests, node->rrset_digests_cap, s->md_len);
		assert(node->rrset_digests);
	}

	node->rrset_digests[node->rrset_digests_len] = calloc(1, s->md_len);
	assert(node->rrset_digests[node->rrset_digests_len]);
	memcpy(node->rrset_digests[node->rrset_digests_len], digest, s->md_len);
	node->rrset_digests_len++;

	char printable[EVP_MAX_MD_SIZE*2+1];
	if (!OPENSSL_buf2hexstr_ex(printable, EVP_MAX_MD_SIZE*2+1, 0, digest, s->md_len, 0))
		errx(1, "%s(%d): OPENSSL_buf2hexstr_ex() failed", __FILE__, __LINE__);

	char *owner_str = ldns_rdf2str(ldns_rr_owner(ldns_rr_list_rr(rrset, 0)));
	fdebugf(stderr, "%s(%d): merkle3_add_rrset added RRSet %s/%d is at root->%u->%u with hash value %s\n", __FILE__, __LINE__,
		owner_str,
		ldns_rr_get_type(ldns_rr_list_rr(rrset, 0)),
		digest[0], digest[1],
		printable);
	free(owner_str);
}

/*
 * merkle3_del_rrset()
 *
 * Delete an RRSet from the Merkle Tree
 */
static void
merkle3_del_rrset(const scheme *s, ldns_rr_list *rrset)
{
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int i;
	merkle3_digest_rrset(s, rrset, digest);

	char printable[EVP_MAX_MD_SIZE*2+1];
	char *owner_str = ldns_rdf2str(ldns_rr_owner(ldns_rr_list_rr(rrset, 0)));
	if (!OPENSSL_buf2hexstr_ex(printable, EVP_MAX_MD_SIZE*2+1, 0, digest, s->md_len, 0))
		errx(1, "%s(%d): OPENSSL_buf2hexstr_ex() failed", __FILE__, __LINE__);
	fdebugf(stderr, "%s(%d): merkle3_del_rrset added RRSet %s/%d is at root->%u->%u with hash value %s\n", __FILE__, __LINE__,
		owner_str,
		ldns_rr_get_type(ldns_rr_list_rr(rrset, 0)),
		digest[0], digest[1],
		printable);
	free(owner_str);

	merkle3_node *node = s->data;	/* root node */

	if (node == 0)
		return;
	if (node->kids == 0)
		return;

	node = node->kids[digest[0]];	/* level-1 node */
	if (node == 0)
		return;
	if (node->kids == 0)
		return;

	node = node->kids[digest[1]];	/* level-2 node */
	if (node == 0)
		return;

	for (i = 0; i < node->rrset_digests_len; i++) {
		if (memcmp(digest, node->rrset_digests[i], s->md_len) != 0)
			continue;
		fdebugf(stderr, "%s(%d): merkle3_del_rrset found match\n", __FILE__, __LINE__);
		/*
		 * swap digest to be deleted with last in the list
		 */
		fdebugf(stderr, "%s(%d): digests_len=%u, i=%u\n", __FILE__, __LINE__, node->rrset_digests_len, i);
		free(node->rrset_digests[i]);
		if (--node->rrset_digests_len != i)
			node->rrset_digests[i] = node->rrset_digests[node->rrset_digests_len];
		node->rrset_digests[node->rrset_digests_len] = 0;
		/*
		 * If there are no more rrset_digests then free the memory
		 */
		if (node->rrset_digests_len == 0) {
			free(node->rrset_digests);
			node->rrset_digests_len = 0;
			node->rrset_digests_cap = 0;
			node->rrset_digests = 0;
		}
		break;
	}
	node = s->data;
	node->dirty = true;
	node = node->kids[digest[0]];
	node->dirty = true;
	node = node->kids[digest[1]];
	node->dirty = true;
}


/*
 * merkle3_tree_free_sub()
 *
 * Walk all branches of the tree and free the data.
 */
static void
merkle3_tree_free_sub(scheme *s, merkle3_node * node)
{
	fdebugf(stderr, "%s(%d): merkle3_tree_free_sub() depth %u, branch %u\n", __FILE__, __LINE__, node->depth, node->branch);
	if (node == 0)
		return;
	if (node->rrset_digests) {
		unsigned int i;
		for (i = 0; i < node->rrset_digests_len; i++)
			free(node->rrset_digests[i]);
		free(node->rrset_digests);
	}
	if (merkle3_tree_depth > node->depth && node->kids) {
		unsigned int branch;
		for (branch = 0; branch < merkle3_tree_width; branch++) {
			if (node->kids[branch]) {
				merkle3_tree_free_sub(s, node->kids[branch]);
				free(node->kids[branch]);
			}
		}
		free(node->kids);
	}
}

/* ============================================================================== */

static unsigned int
my_hashfunc(const void *rr)
{
	ldns_status x;
	char *key;
	unsigned int ret;
	ldns_buffer *b = ldns_buffer_new(LDNS_MAX_PACKETLEN);
	assert(b);
	x = ldns_rdf2buffer_str(b, ldns_rr_owner(rr));
	assert(x == LDNS_STATUS_OK);
	x = ldns_rr_type2buffer_str(b, ldns_rr_get_type(rr));
	assert(x == LDNS_STATUS_OK);
	x = ldns_buffer_reserve(b, 1);
	assert(x != 0);
	ldns_buffer_write_char(b, 0);
	key = ldns_buffer_export(b);
	ldns_buffer_free(b);
	ret = SuperFastHash(key, strlen(key));
	free(key);
	return ret;
}

static int
my_hashkeycmp(const void *a, const void *b)
{
	if (ldns_rr_get_type(a) < ldns_rr_get_type(b))
		return -1;
	if (ldns_rr_get_type(a) > ldns_rr_get_type(b))
		return 1;
	return ldns_dname_compare(ldns_rr_owner(a), ldns_rr_owner(b));
}

static void
my_hashfree(void *p)
{
	fdebugf(stderr, "%s(%d) my_hashfree %p\n", __FILE__, __LINE__, p);
	ldns_rr_list_deep_free(p);
}

static void
my_keyfree(void *p)
{
	fdebugf(stderr, "%s(%d) my_keyfree %p\n", __FILE__, __LINE__, p);
	ldns_rr_free(p);
}

/* ============================================================================== */

scheme *
merkle3_new(uint8_t opt_scheme)
{
	scheme *s;
	assert(241 == opt_scheme);
	fdebugf(stderr, "Creating Merkle Tree of scheme %u\n", opt_scheme);
	s = calloc(1, sizeof(*s));
	assert(s);
	s->scheme = opt_scheme;
	s->add = merkle3_add_rr;
	s->del = merkle3_del_rr;
	s->find = merkle3_find_rrs;
	s->calc = merkle3_calc_digest;
	s->iter = merkle3_iterate;
	s->free = merkle3_free;
	s->data = calloc(1, sizeof(merkle3_node));
	assert(s->data);
	rrsets = hash_create(1<<20, my_hashfunc, my_hashkeycmp, my_hashfree, my_keyfree);
	assert(rrsets);
#if ZONEMD_SAVE_LEAF_COUNTS
	save_leaf_counts = fopen("leaf-counts.dat", "w");
#endif
	return s;
}


/*
 * ...
 */
int
merkle3_add_rr(const scheme *s, const ldns_rr * rr)
{
	fdebugf(stderr, "%s(%d): merkle3_add_rr\n", __FILE__, __LINE__);
	/*
	 * First, see if we are adding to an existing rrset
	 */
	ldns_rr_list *rrset = hash_find(rr, rrsets);
	if (rrset == 0) {
		rrset = ldns_rr_list_new();
		assert(rrset);
		ldns_rr_list_push_rr(rrset, rr);
		/*
		 * make a fake RR just to be used as the hashtbl key, ugh
		 */
		ldns_rr *key = ldns_rr_new_frm_type(ldns_rr_get_type(rr));
		assert(key);
		ldns_rr_set_owner(key, ldns_dname_clone_from(ldns_rr_owner(rr), 0));
		hash_add(key, rrset, rrsets);
		/* key will leak memory */
	} else if (ldns_rr_list_rr_count(rrset) == 0) {
		ldns_rr_list_push_rr(rrset, rr);
	} else {
		merkle3_del_rrset(s, rrset);
		ldns_rr_list_push_rr(rrset, rr);
	}
	merkle3_add_rrset(s, rrset);
	return 0;
}

/*
 * ...
 */
int
merkle3_del_rr(const scheme *s, const ldns_rr * find)
{
	fdebugf(stderr, "%s(%d): merkle3_del_rr\n", __FILE__, __LINE__);
	ldns_rr_list *rrset = hash_find(find, rrsets);
	unsigned int i;
	if (rrset == 0)
		return 1;       /* RRset not found */
	for (i = 0; i < ldns_rr_list_rr_count(rrset); i++) {
		ldns_rr *rr = ldns_rr_list_rr(rrset, i);
		if (ldns_rr_compare(rr, find) == 0) {
			merkle3_del_rrset(s, rrset);
			zonemd_remove_rr_from_rrlist(rrset, rr, i);
			if (ldns_rr_list_rr_count(rrset) > 0)
				merkle3_add_rrset(s, rrset);
			return 0;
		}
	}
	return 1;	/* RR not found in RRset */
}

/*
 * ...
 */
ldns_rr_list *
merkle3_find_rrs(const scheme *s, const ldns_rdf *owner, ldns_rr_type type, ldns_rr_type covered)
{
	ldns_rr_list *ret = ldns_rr_list_new();
	ldns_rr *find = ldns_rr_new_frm_type(type);	// so dumb
	assert(find);
	ldns_rr_set_owner(find, ldns_rdf_clone(owner));
	ldns_rr_list *rrlist = hash_find(find, rrsets);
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
	ldns_rr_free(find);
	return ret;
}


/*
 * Iterate over ALL RRs in the zone.
 */
void
merkle3_iterate(const scheme *s, const scheme_iterate_cb cb, const void *cb_data)
{
	unsigned int i;
	unsigned int j;
	unsigned int n = hash_count(rrsets);
	hash_iter_init(rrsets);
	for (i = 0; i < n; i++) {
		ldns_rr_list *rrlist = (ldns_rr_list *) hash_iterate(rrsets);
		for (j = 0; j < ldns_rr_list_rr_count(rrlist); j++) {
			ldns_rr *rr = ldns_rr_list_rr(rrlist, j);
			cb(rr, cb_data);
		}
	}
}

static int
sort_cmper(const void *a, const void *b, void *plen)
{
	unsigned char *A = * (unsigned char **) a;
	unsigned char *B = * (unsigned char **) b;
	size_t len = * (size_t *) plen;
	return memcmp(A, B, len);
}


static unsigned int
merkle3_calc_digest_sub(const scheme *s, merkle3_node *node, const EVP_MD * md, unsigned char *buf, const char *nonce)
{
	EVP_MD_CTX *ctx;
	int cnt = 0;
	fdebugf(stderr, "%s(%d): merkle3_calc_digest at depth %u, branch %u\n", __FILE__, __LINE__, node->depth, node->branch);
	if (!node->dirty)
		return 0;
	ctx = EVP_MD_CTX_create();
	assert(ctx);
	if (!EVP_DigestInit(ctx, md))
		errx(1, "%s(%d): Digest init failed", __FILE__, __LINE__);
	if (nonce)
		if (!EVP_DigestUpdate(ctx, nonce, strlen(nonce)))
			errx(1, "%s(%d): Digest update failed", __FILE__, __LINE__);
	if (merkle3_tree_depth > node->depth) {
		/* recurse down */
		unsigned int branch;
		assert(node->kids);
		for (branch = 0; branch < merkle3_tree_width; branch++) {
			unsigned int n;
			if (node->kids[branch] == 0)
				continue;
			n = merkle3_calc_digest_sub(s, node->kids[branch], md, (unsigned char *) node->digest, 0);
			if (n > 0) {
				if (!EVP_DigestUpdate(ctx, node->digest, EVP_MD_size(md)))
					errx(1, "%s(%d): Digest update failed", __FILE__, __LINE__);
				cnt++;
			}
		}
	} else if (node->rrset_digests_len) {
		/*
		 * Sort the per-RRset leaf values and then hash them
		 */
		size_t sortlen = s->md_len;
		qsort_r(node->rrset_digests, node->rrset_digests_len, sizeof(*node->rrset_digests), sort_cmper, &sortlen);
		unsigned int i;
		for (i = 0; i < node->rrset_digests_len; i++) {
			if (!EVP_DigestUpdate(ctx, node->rrset_digests[i], s->md_len))
				errx(1, "%s(%d): Digest update failed", __FILE__, __LINE__);
			cnt++;
		}
	}
	if (!EVP_DigestFinal_ex(ctx, buf, 0))
		errx(1, "%s(%d): Digest final failed", __FILE__, __LINE__);
	EVP_MD_CTX_destroy(ctx);

#if DEBUG
	char printable[EVP_MAX_MD_SIZE*2+1];
	if (!OPENSSL_buf2hexstr_ex(printable, EVP_MAX_MD_SIZE*2+1, 0, buf, s->md_len, 0))
		errx(1, "%s(%d): OPENSSL_buf2hexstr_ex() failed", __FILE__, __LINE__);
#endif
	fdebugf(stderr, "%s(%d) merkle3_calc_digest at %u, %u is %s\n", __FILE__, __LINE__, node->depth, node->branch, printable);
	node->dirty = false;
	return cnt;
}

void
merkle3_calc_digest(const scheme *s, const EVP_MD * md, unsigned char *buf, const char *nonce)
{
	merkle3_calc_digest_sub(s, s->data, md, buf, nonce);
}

void
merkle3_free(scheme *s)
{
	assert(s->data);
	merkle3_tree_free_sub(s, s->data);
	free(s->data);
	free(s);
	hash_destroy(rrsets);
	rrsets = 0;
#if ZONEMD_SAVE_LEAF_COUNTS
	fclose(save_leaf_counts);
	save_leaf_counts = 0;
#endif
}
