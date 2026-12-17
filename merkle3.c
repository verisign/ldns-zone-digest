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

/*
 * This hash table holds the zone data.  Each item in the hash table is
 * an RRset in the form of an ldns_rr_list.  All RRs in the RRset have
 * the same owner/type.
 */
hashtbl *zonedata = 0;


/* ============================================================================== */

/*
 * merkle3_digest_rrset()
 *
 * Calculates a hash/digest for an RRset.  The digest algorithm to use
 * comes from the scheme structure.
 */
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
 * Add an RRSet to the Merkle Tree.
 */
static void
merkle3_add_rrset(const scheme *s, ldns_rr_list *rrset)
{
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned char branch;
	const ldns_rr *rr0;

	/*
	 * Don't include apex ZONEMD records in the Merkle structure.
	 */
	assert(ldns_rr_list_rr_count(rrset) > 0);
	rr0 = ldns_rr_list_rr(rrset, 0);
	if (ldns_rr_get_type(rr0) == LDNS_RR_TYPE_ZONEMD)
		if (ldns_dname_compare(ldns_rr_owner(rr0), origin) == 0)
			return;

	/*
	 * Find the leaf node where this RRset belongs, adding (and
	 * dirtying) nodes along on the path if necessary.
         */

	merkle3_digest_rrset(s, rrset, digest);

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
		snprintf(node->kids[branch]->branch_str, sizeof(node->branch_str), "%u/%03u", 0, digest[0]);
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
		snprintf(node->kids[branch]->branch_str, sizeof(node->branch_str), "%u/%03u/%03u", 0, digest[0], digest[1]);
	}
	node = node->kids[branch];      /* level-2 node */
	node->dirty = true;

	/*
	 * Now add the RRset hash value to the set of leaf nodes, which
	 * are in the rrset_digests array.
	 */

	if (node->rrset_digests_len == node->rrset_digests_cap) {
		node->rrset_digests_cap = node->rrset_digests_cap ? node->rrset_digests_cap << 1 : 4;
		node->rrset_digests = reallocarray(node->rrset_digests, node->rrset_digests_cap, s->md_len);
		assert(node->rrset_digests);
	}

	node->rrset_digests[node->rrset_digests_len] = calloc(1, s->md_len);
	assert(node->rrset_digests[node->rrset_digests_len]);
	memcpy(node->rrset_digests[node->rrset_digests_len], digest, s->md_len);
	node->rrset_digests_len++;

	char *owner_str = ldns_rdf2str(ldns_rr_owner(rr0));
	fdebugf(stderr, "%s(%d): merkle3_add_rrset added RRSet %s/%d is at 0/%03u/%03u with hash value %s\n", __FILE__, __LINE__,
		owner_str,
		ldns_rr_get_type(rr0),
		digest[0], digest[1],
		digest2str(digest, s->md_len));
	free(owner_str);
}

/*
 * merkle3_del_rrset()
 *
 * Delete an RRSet from the Merkle Tree.
 */
static void
merkle3_del_rrset(const scheme *s, ldns_rr_list *rrset)
{
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int i;

	merkle3_digest_rrset(s, rrset, digest);

	char *owner_str = ldns_rdf2str(ldns_rr_owner(ldns_rr_list_rr(rrset, 0)));
	fdebugf(stderr, "%s(%d): merkle3_del_rrset added RRSet %s/%d is at 0/%03u/%03u with hash value %s\n", __FILE__, __LINE__,
		owner_str,
		ldns_rr_get_type(ldns_rr_list_rr(rrset, 0)),
		digest[0], digest[1],
		digest2str(digest, s->md_len));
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

	/*
	 * We've found where this RRset belongs in the Merkle tree.
	 */

	for (i = 0; i < node->rrset_digests_len; i++) {
		if (memcmp(digest, node->rrset_digests[i], s->md_len) != 0)
			continue;
		fdebugf(stderr, "%s(%d): merkle3_del_rrset found match\n", __FILE__, __LINE__);
		/*
		 * swap digest to be deleted with last in the list
		 */
		free(node->rrset_digests[i]);
		if (--node->rrset_digests_len != i)
			node->rrset_digests[i] = node->rrset_digests[node->rrset_digests_len];
		node->rrset_digests[node->rrset_digests_len] = 0;
		/*
		 * If there are no more rrset_digests then free the
		 * memory.  Note, that this frees up empty leaf nodes,
		 * but does not remove empty branch/inner nodes.
		 */
		if (node->rrset_digests_len == 0) {
			free(node->rrset_digests);
			node->rrset_digests_len = 0;
			node->rrset_digests_cap = 0;
			node->rrset_digests = 0;
		}
		break;
	}

	/*
	 * Mark inner nodes on the path as dirty.
	 */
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
 * Walk all branches of the Merkle tree and free the data.
 */
static void
merkle3_tree_free_sub(scheme *s, merkle3_node * node)
{
	// fdebugf(stderr, "%s(%d): merkle3_tree_free_sub() depth %u, branch %3u\n", __FILE__, __LINE__, node->depth, node->branch);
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

/*
 * Hash function for the zonedata hash table.  This converts an RR
 * into an integer, which is then used as the hash table location.
 */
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

/*
 * Compare two RRs in the zonedata hash table.
 */
static int
my_hashkeycmp(const void *a, const void *b)
{
	if (ldns_rr_get_type(a) < ldns_rr_get_type(b))
		return -1;
	if (ldns_rr_get_type(a) > ldns_rr_get_type(b))
		return 1;
	return ldns_dname_compare(ldns_rr_owner(a), ldns_rr_owner(b));
}

/*
 * Free the items in the zonedata hash table.
 */
static void
my_hashfree(void *p)
{
	// fdebugf(stderr, "%s(%d) my_hashfree %p\n", __FILE__, __LINE__, p);
	ldns_rr_list_deep_free(p);
}

/*
 * Free the keys in the zonedata hash table.
 */
static void
my_keyfree(void *p)
{
	// fdebugf(stderr, "%s(%d) my_keyfree %p\n", __FILE__, __LINE__, p);
	ldns_rr_free(p);
}

/* ============================================================================== */

/*
 * Create a new Merkle3 scheme structure.
 */
scheme *
merkle3_new(uint8_t opt_scheme)
{
	scheme *s;
        merkle3_node *root;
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
	root = calloc(1, sizeof(merkle3_node));
	assert(root);
	snprintf(root->branch_str, sizeof(root->branch_str), "%u", 0);
	s->data = root;
	zonedata = hash_create(1<<20, my_hashfunc, my_hashkeycmp, my_hashfree, my_keyfree);
	assert(zonedata);
	return s;
}


/*
 * merkle3_add_rr()
 *
 * Adds an RR to the zone data and to the Merkle tree.  Since merkle3
 * leaf nodes are RRset hash values, those are stored separately and
 * since this function operates on RRs, it must first delete any existing
 * RRset data before adding back the RRset corresponding to this RR.
 */
int
merkle3_add_rr(const scheme *s, const ldns_rr * rr)
{
	fdebugf(stderr, "%s(%d): merkle3_add_rr\n", __FILE__, __LINE__);
	ldns_rr_list *rrset = hash_find(rr, zonedata);
	if (rrset == 0) {
		/*
		 * The RRset doesn't yet exist, so we have to make a
		 * new one.
		 */
		rrset = ldns_rr_list_new();
		assert(rrset);
		ldns_rr_list_push_rr(rrset, rr);
		/*
		 * make a fake RR just to be used as the hashtbl key, ugh
		 */
		ldns_rr *key = my_rr_create(ldns_rr_owner(rr), ldns_rr_get_type(rr), 0);
		hash_add(key, rrset, zonedata);
	} else if (ldns_rr_list_rr_count(rrset) == 0) {
		/*
		 * The RRset leaf node already exists and we can
		 * just append to it.
		 */
		ldns_rr_list_push_rr(rrset, rr);
	} else {
		/*
		 * An RRset already exists that we adding to, so
		 * first we have do delete the old RRset from
		 * the Merkle tree.
		 */
		merkle3_del_rrset(s, rrset);
		ldns_rr_list_push_rr(rrset, rr);
	}
	/*
	 * Now add the RRset to the Merkle tree.
	 */
	merkle3_add_rrset(s, rrset);
	return 0;
}

/*
 * merkle3_del_rr()
 *
 * Deletes an RR from the zone and the Merkle tree.  If deleting this
 * RR leaves other RRs still in the corresponding RRset then we have to
 * add the reamining RRset back to the Merkle tree.
 */
int
merkle3_del_rr(const scheme *s, const ldns_rr * find)
{
	fdebugf(stderr, "%s(%d): merkle3_del_rr\n", __FILE__, __LINE__);
	ldns_rr_list *rrset = hash_find(find, zonedata);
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
 * merkle3_find_rrs()
 *
 * Find RRs matching the given owner name and type
 * If 'type' is RRISG then signatures of type 'covered' are matched.
 *
 * Caller responsible for freeing returned ldns_rr_list.
 */
ldns_rr_list *
merkle3_find_rrs(const scheme *s, const ldns_rdf *owner, ldns_rr_type type, ldns_rr_type covered)
{
	ldns_rr_list *ret = ldns_rr_list_new();
	ldns_rr *find = ldns_rr_new_frm_type(type);	// so dumb
	assert(find);
	ldns_rr_set_owner(find, ldns_rdf_clone(owner));
	ldns_rr_list *rrlist = hash_find(find, zonedata);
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
 * merkle3_iterate()
 *
 * Iterate over ALL RRs in the zonedata hash table.
 */
void
merkle3_iterate(const scheme *s, const scheme_iterate_cb cb, const void *cb_data)
{
	unsigned int i;
	unsigned int j;
	unsigned int n = hash_count(zonedata);
	hash_iter_init(zonedata);
	for (i = 0; i < n; i++) {
		ldns_rr_list *rrlist = (ldns_rr_list *) hash_iterate(zonedata);
		for (j = 0; j < ldns_rr_list_rr_count(rrlist); j++) {
			ldns_rr *rr = ldns_rr_list_rr(rrlist, j);
			cb(rr, cb_data);
		}
	}
}

/*
 * sort_cmper()
 *
 * comparison function for qsort().  It compares hash/digest
 * values of length *plen.
 */
static int
sort_cmper(const void *a, const void *b, void *plen)
{
	unsigned char *A = * (unsigned char **) a;
	unsigned char *B = * (unsigned char **) b;
	size_t len = * (size_t *) plen;
	return memcmp(A, B, len);
}


/*
 * merkle3_calc_digest_sub()
 *
 * Recursive digest calculation for the merkle3 scheme.
 *
 * This function returns the number of children that were input to the
 * hash function.  If the return count is zero, then the node is empty
 * even though it exists.  Empty nodes are excluded from the digest
 * calculation.
 */
static unsigned int
merkle3_calc_digest_sub(const scheme *s, merkle3_node *node, const EVP_MD * md, unsigned char *buf, const char *nonce)
{
	EVP_MD_CTX *ctx;
	int cnt = 0;

	/*
	   If this node hasn't been touched then there is no reason to
	   recalculate the digest below here.
	 */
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
		/*
		 * recurse down the inner nodes
		 */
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
		size_t cmplen = s->md_len;
		qsort_r(node->rrset_digests, node->rrset_digests_len, sizeof(*node->rrset_digests), sort_cmper, &cmplen);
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

	if (cnt)
		fdebugf(stderr, "%s(%d) merkle3_calc_digest at %-9s is %s\n", __FILE__, __LINE__,
			node->branch_str, digest2str(buf, s->md_len));
	node->dirty = false;
	return cnt;
}

/*
 * merkle3_calc_digest()
 *
 * Entry point to the recursive digest calculation.
 */
void
merkle3_calc_digest(const scheme *s, const EVP_MD * md, unsigned char *buf, const char *nonce)
{
	merkle3_calc_digest_sub(s, s->data, md, buf, nonce);
}

/*
 * merkle3_free()
 *
 * Free everything associated with the scheme.
 */
void
merkle3_free(scheme *s)
{
	assert(s->data);
	merkle3_tree_free_sub(s, s->data);
	free(s->data);
	free(s);
	hash_destroy(zonedata);
	zonedata = 0;
}
