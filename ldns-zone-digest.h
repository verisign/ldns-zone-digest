#include <openssl/evp.h>

#if DEBUG
#define fdebugf(...) fprintf(__VA_ARGS__)
#else
#define fdebugf(...) (void)0
#endif


void zonemd_rrlist_digest(ldns_rr_list *rrlist, EVP_MD_CTX *ctx);
void zonemd_print_digest(FILE *fp, const char *preamble, const unsigned char *buf, unsigned int len, const char *postamble);
bool zonemd_remove_rr_from_rrlist(ldns_rr_list *rrlist, ldns_rr *rr, unsigned int i);
ldns_rr_type my_typecovered(ldns_rr *);


typedef struct _scheme scheme;

typedef void (*scheme_iterate_cb)(const ldns_rr *, const void *scheme_iterate_data);

typedef scheme *(scheme_new)(uint8_t);
typedef int (scheme_add_rr)(const struct _scheme *, const ldns_rr *for_rr);
typedef int (scheme_del_rr)(const struct _scheme *, const ldns_rr *for_rr);
typedef ldns_rr_list *(scheme_find_rrs)(const struct _scheme *, const ldns_rdf *owner, ldns_rr_type type, ldns_rr_type covered);
typedef void (scheme_calc_digest)(const struct _scheme *, const EVP_MD * md, unsigned char *buf, const char *nonce);
typedef void (scheme_iterate)(const struct _scheme *, scheme_iterate_cb, const void *scheme_iterate_data);
typedef void (scheme_free)(struct _scheme *);

struct _scheme {
	uint8_t scheme;
	scheme_add_rr *add;
	scheme_del_rr *del;
	scheme_find_rrs *find;
	scheme_calc_digest *calc;
	scheme_iterate *iter;
	scheme_free *free;
	const EVP_MD *md;
	size_t md_len;
	void *data;
};
