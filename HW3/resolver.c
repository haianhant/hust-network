
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>

#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

#include <curl/curl.h>
#include <json-c/json.h>

/* -------------------- Small dynamic buffer for CURL -------------------- */
typedef struct {
    char *data;
    size_t size;
} mem_t;

static size_t write_cb(void *contents, size_t size, size_t nmemb, void *userp) {
    size_t realsize = size * nmemb;
    mem_t *mem = (mem_t*)userp;
    char *ptr = realloc(mem->data, mem->size + realsize + 1);
    if (!ptr) return 0;
    mem->data = ptr;
    memcpy(&(mem->data[mem->size]), contents, realsize);
    mem->size += realsize;
    mem->data[mem->size] = '\0';
    return realsize;
}

static void mem_init(mem_t *m) {
    m->data = malloc(1);
    m->size = 0;
    if (m->data) m->data[0] = '\0';
}

static void mem_free(mem_t *m) {
    free(m->data);
    m->data = NULL;
    m->size = 0;
}

/* -------------------- Utility -------------------- */
// ...existing code... (removed unused is_digits)


static int is_valid_ipv4(const char *s) {
    // Validate IPv4 dotted quad: a.b.c.d with each 0..255, no leading zeros except "0"
    if (!s || !*s) return 0;
    int parts = 0;
    const char *q = s;
    while (*q) {
        // first char of a part must be digit
        if (!isdigit((unsigned char)*q)) return 0;
        int digits = 0;
        int v = 0;
        const char *start = q;
        while (*q && isdigit((unsigned char)*q)) {
            v = v * 10 + (*q - '0');
            digits++;
            if (digits > 3) return 0;
            q++;
        }
        if (digits == 0) return 0;
        if (v < 0 || v > 255) return 0;
        if (digits > 1 && *start == '0') return 0; // disallow "01"
        parts++;
        if (*q == '.') {
            if (parts >= 4) return 0; // too many parts
            q++; // skip dot
            if (!*q) return 0; // trailing dot
        } else if (*q == '\0') {
            break;
        } else {
            return 0; // invalid char
        }
    }
    return parts == 4;
}

// ...existing code... (removed unused to_lower_str)

/* -------------------- DNS resolution -------------------- */
static int resolve_domain(const char *domain, char ***ips_out, int *ips_count) {
    struct addrinfo hints, *res, *p;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET; // IPv4 as per course examples
    hints.ai_socktype = SOCK_STREAM;
    int rc = getaddrinfo(domain, NULL, &hints, &res);
    if (rc != 0) return -1;

    // Collect unique IPv4 strings
    char **ips = NULL;
    int count = 0;
    char buf[INET_ADDRSTRLEN];
    for (p = res; p != NULL; p = p->ai_next) {
        struct sockaddr_in *addr = (struct sockaddr_in*)p->ai_addr;
        const char *s = inet_ntop(AF_INET, &addr->sin_addr, buf, sizeof(buf));
        if (!s) continue;
        // Dedup
        int exists = 0;
        for (int i = 0; i < count; ++i) {
            if (strcmp(ips[i], s) == 0) { exists = 1; break; }
        }
        if (!exists) {
            ips = realloc(ips, sizeof(char*) * (count + 1));
            ips[count] = strdup(s);
            count++;
        }
    }
    freeaddrinfo(res);
    *ips_out = ips;
    *ips_count = count;
    return count > 0 ? 0 : -1;
}

static int reverse_lookup(const char *ip, char **official_name, char ***aliases_out, int *alias_count) {
    struct in_addr addr;
    if (inet_aton(ip, &addr) == 0) return -1;
    struct hostent *he = gethostbyaddr((const void*)&addr, sizeof(addr), AF_INET);
    if (!he || !he->h_name) return -1;

    *official_name = strdup(he->h_name);

    // Collect aliases
    int count = 0;
    char **aliases = NULL;
    if (he->h_aliases) {
        for (char **p = he->h_aliases; *p; ++p) {
            aliases = realloc(aliases, sizeof(char*) * (count + 1));
            aliases[count++] = strdup(*p);
        }
    }
    *aliases_out = aliases;
    *alias_count = count;
    return 0;
}

/* -------------------- VirusTotal -------------------- */
static int vt_fetch_json(const char *url, const char *api_key, mem_t *out) {
    CURL *curl = curl_easy_init();
    if (!curl) return -1;
    struct curl_slist *headers = NULL;
    char auth[4096];
    snprintf(auth, sizeof(auth), "x-apikey: %s", api_key);
    headers = curl_slist_append(headers, auth);

    mem_init(out);
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 15L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, out);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);

    CURLcode res = curl_easy_perform(curl);
    long code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    /* Keep headers/cleanup after we inspect the result so we can print diagnostics */
    if (res != CURLE_OK || code >= 400) {
        /* Print helpful debugging information to stderr */
        fprintf(stderr, "VirusTotal fetch failed: curl=%s, http_code=%ld\n", curl_easy_strerror(res), code);
        if (out && out->data && out->size > 0) {
            fprintf(stderr, "VirusTotal response body:\n%.*s\n", (int)out->size, out->data);
        }
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        mem_free(out);
        return -1;
    }

    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return 0;
}

static void vt_print_stats(const char *json_str) {
    struct json_object *root = json_tokener_parse(json_str);
    if (!root) { printf("VirusTotal: unable to parse JSON\n"); return; }
    struct json_object *data=NULL,*attr=NULL,*stats=NULL;
    if (json_object_object_get_ex(root, "data", &data) &&
        json_object_object_get_ex(data, "attributes", &attr) &&
        json_object_object_get_ex(attr, "last_analysis_stats", &stats)) {
        int harmless = 0, malicious = 0, suspicious = 0, undetected = 0, timeout = 0;
        struct json_object *tmp;
        if (json_object_object_get_ex(stats, "harmless", &tmp)) harmless = json_object_get_int(tmp);
        if (json_object_object_get_ex(stats, "malicious", &tmp)) malicious = json_object_get_int(tmp);
        if (json_object_object_get_ex(stats, "suspicious", &tmp)) suspicious = json_object_get_int(tmp);
        if (json_object_object_get_ex(stats, "undetected", &tmp)) undetected = json_object_get_int(tmp);
        if (json_object_object_get_ex(stats, "timeout", &tmp)) timeout = json_object_get_int(tmp);
        printf("VirusTotal: harmless=%d suspicious=%d malicious=%d undetected=%d timeout=%d\n",
               harmless, suspicious, malicious, undetected, timeout);
    } else {
        printf("VirusTotal: no stats\n");
    }
    json_object_put(root);
}

static void vt_check(const char *input, int is_ip) {
    const char *api = getenv("VT_API_KEY");
    if (!api || !*api) return; // silent if no key
    char url[4096];
    if (is_ip) {
        snprintf(url, sizeof(url), "https://www.virustotal.com/api/v3/ip_addresses/%s", input);
    } else {
        snprintf(url, sizeof(url), "https://www.virustotal.com/api/v3/domains/%s", input);
    }
    mem_t m; if (vt_fetch_json(url, api, &m) == 0) {
        vt_print_stats(m.data);
        mem_free(&m);
    } else {
        printf("VirusTotal: request failed\n");
    }
}

/* -------------------- Simple HTML parsing utilities -------------------- */

typedef struct {
    char **items;
    size_t count;
} strlist_t;

static void strlist_init(strlist_t *L) { L->items = NULL; L->count = 0; }

static void strlist_add(strlist_t *L, const char *s) {
    if (!s || !*s) return;
    // Dedup
    for (size_t i = 0; i < L->count; ++i) if (strcmp(L->items[i], s) == 0) return;
    L->items = realloc(L->items, sizeof(char*) * (L->count + 1));
    L->items[L->count++] = strdup(s);
}

static void strlist_free(strlist_t *L) {
    for (size_t i = 0; i < L->count; ++i) free(L->items[i]);
    free(L->items);
    L->items = NULL; L->count = 0;
}

static int strcasecmp_wrap(const void *a, const void *b) {
    const char *sa = *(const char * const *)a;
    const char *sb = *(const char * const *)b;
    // Compare based on first character (alphabetical order by first letter), fallback to full compare
    unsigned char ca = sa[0], cb = sb[0];
    int da = tolower(ca) - tolower(cb);
    if (da != 0) return da;
    return strcasecmp(sa, sb);
}

static int starts_with(const char *s, const char *prefix) {
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

static char *join_url(const char *base, const char *rel) {
    if (!rel || !*rel) return NULL;
    if (starts_with(rel, "http://") || starts_with(rel, "https://")) return strdup(rel);
    if (starts_with(rel, "//")) {
        // Scheme-relative
        if (starts_with(base, "https://")) {
            char *r = malloc(strlen("https:") + strlen(rel) + 1);
            sprintf(r, "https:%s", rel);
            return r;
        } else {
            char *r = malloc(strlen("http:") + strlen(rel) + 1);
            sprintf(r, "http:%s", rel);
            return r;
        }
    }
    // Build from base host
    // Extract scheme://host[:port]/
    const char *p = strstr(base, "://");
    if (!p) return NULL;
    p += 3;
    const char *slash = strchr(p, '/');
    size_t hostlen = slash ? (size_t)(slash - base) : strlen(base);
    char *root = strndup(base, hostlen); // e.g., https://example.com
    char *res = NULL;
    if (rel[0] == '/') {
        res = malloc(strlen(root) + strlen(rel) + 1);
        sprintf(res, "%s%s", root, rel);
    } else {
        // relative path, append to root + '/'
        res = malloc(strlen(root) + 1 + strlen(rel) + 1);
        sprintf(res, "%s/%s", root, rel);
    }
    free(root);
    return res;
}

static void strip_scripts_and_styles(char *html) {
    const char *tags[][2] = { {"<script", "</script>"}, {"<style", "</style>"} };
    for (int k=0;k<2;k++) {
        char *open;
        while ((open = strcasestr(html, tags[k][0])) != NULL) {
            char *close = strcasestr(open, tags[k][1]);
            if (!close) { // no closing tag; truncate at open
                *open = '\0';
                break;
            } else {
                char *after = close + strlen(tags[k][1]);
                memmove(open, after, strlen(after)+1);
            }
        }
    }
}

static char *extract_text(const char *html_in) {
    // Make a writable copy
    char *html = strdup(html_in);
    if (!html) return NULL;
    strip_scripts_and_styles(html);
    // Remove tags
    size_t len = strlen(html);
    char *out = malloc(len + 1);
    size_t j = 0;
    int in_tag = 0;
    for (size_t i=0;i<len;i++) {
        char c = html[i];
        if (c == '<') { in_tag = 1; continue; }
        if (c == '>') { in_tag = 0; continue; }
        if (!in_tag) {
            if (c == '\r' || c == '\t') c = ' ';
            out[j++] = c;
        }
    }
    out[j] = '\0';
    // Collapse whitespace
    size_t w = 0; int prev_space = 1;
    for (size_t i=0;i<j;i++) {
        char c = out[i];
        int space = (c==' ' || c=='\n');
        if (space) {
            if (!prev_space) out[w++] = '\n'; // break into logical lines
        } else {
            out[w++] = c;
        }
        prev_space = space;
    }
    out[w] = '\0';
    free(html);
    return out;
}

static void parse_links_and_videos(const char *html, const char *base_url, strlist_t *links, strlist_t *videos) {
    const char *p = html;
    while ((p = strcasestr(p, "href=")) != NULL) {
        p += 5;
        while (*p && (*p==' ')) p++;
        if (*p=='\"' || *p=='\'') {
            char quote = *p++;
            const char *start = p;
            while (*p && *p != quote) p++;
            size_t n = (size_t)(p - start);
            if (n > 0) {
                char *rel = strndup(start, n);
                char *abs = join_url(base_url, rel);
                if (abs) {
                    strlist_add(links, abs);
                    if (strstr(abs, "youtube.com/watch") || strstr(abs, "youtu.be/")) {
                        strlist_add(videos, abs);
                    }
                    free(abs);
                }
                free(rel);
            }
            if (*p == quote) p++;
        }
    }
    // Also look for <video src="...">
    p = html;
    while ((p = strcasestr(p, "<video")) != NULL) {
        const char *s = strcasestr(p, "src=");
        if (!s) { p += 6; continue; }
        s += 4;
        while (*s && (*s==' ')) s++;
        if (*s=='\"' || *s=='\'') {
            char quote = *s++;
            const char *start = s;
            while (*s && *s != quote) s++;
            size_t n = (size_t)(s - start);
            if (n > 0) {
                char *rel = strndup(start, n);
                char *abs = join_url(base_url, rel);
                if (abs) { strlist_add(videos, abs); free(abs); }
                free(rel);
            }
        }
        p += 6;
    }
}

static int fetch_url(const char *url, mem_t *out) {
    CURL *curl = curl_easy_init();
    if (!curl) return -1;
    mem_init(out);
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 20L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, out);
    CURLcode res = curl_easy_perform(curl);
    long code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    curl_easy_cleanup(curl);
    if (res != CURLE_OK || code >= 400) {
        mem_free(out);
        return -1;
    }
    return 0;
}

static void save_csv_sorted(const char *filename, strlist_t *L, const char *header) {
    if (!L || L->count == 0) {
        // still create empty file with header to show steps
        FILE *f = fopen(filename, "w");
        if (f) {
            if (header) fprintf(f, "%s\n", header);
            fclose(f);
        }
        return;
    }
    qsort(L->items, L->count, sizeof(char*), strcasecmp_wrap);
    FILE *f = fopen(filename, "w");
    if (!f) return;
    if (header) fprintf(f, "%s\n", header);
    for (size_t i = 0; i < L->count; ++i) {
        // naive CSV escaping for quotes
        const char *s = L->items[i];
        int need_quote = strchr(s, ',') || strchr(s, '"') || strchr(s, '\n');
        if (need_quote) {
            fputc('"', f);
            for (const char *p = s; *p; ++p) {
                if (*p == '"') fputc('"', f);
                fputc(*p, f);
            }
            fputc('"', f);
        } else {
            fputs(s, f);
        }
        fputc('\n', f);
    }
    fclose(f);
}

static void crawl_and_save(const char *domain) {
    // Try https first, then http
    char url[1024];
    mem_t m = {0};
    snprintf(url, sizeof(url), "https://%s", domain);
    int ok = fetch_url(url, &m);
    if (ok != 0) {
        snprintf(url, sizeof(url), "http://%s", domain);
        ok = fetch_url(url, &m);
    }
    if (ok != 0) {
        // create empty CSVs to show attempt
        strlist_t empty; strlist_init(&empty);
        save_csv_sorted("links.csv", &empty, "link");
        save_csv_sorted("videos.csv", &empty, "video");
        save_csv_sorted("text.csv", &empty, "text");
        return;
    }
    // Parse
    strlist_t links, videos;
    strlist_init(&links); strlist_init(&videos);
    parse_links_and_videos(m.data, url, &links, &videos);

    // Text
    char *text = extract_text(m.data);
    strlist_t texts; strlist_init(&texts);
    if (text) {
        // Split on newlines into "lines"
        char *p = text;
        char *line;
        while ((line = strsep(&p, "\n")) != NULL) {
            // trim
            while (*line && isspace((unsigned char)*line)) line++;
            size_t L = strlen(line);
            while (L>0 && isspace((unsigned char)line[L-1])) line[--L] = 0;
            if (L > 0) strlist_add(&texts, line);
        }
    }

    save_csv_sorted("links.csv", &links, "link");
    save_csv_sorted("videos.csv", &videos, "video");
    save_csv_sorted("text.csv", &texts, "text");

    free(text);
    strlist_free(&links);
    strlist_free(&videos);
    strlist_free(&texts);
    mem_free(&m);
}

/* -------------------- Main -------------------- */
int main(int argc, char *argv[]) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <domain_or_ipv4>\n", argv[0]);
        return 1;
    }
    const char *input = argv[1];
    int input_is_ip = is_valid_ipv4(input);

    curl_global_init(CURL_GLOBAL_DEFAULT);

    if (input_is_ip) {
        char *official = NULL;
        char **aliases = NULL; int alias_count = 0;
        if (reverse_lookup(input, &official, &aliases, &alias_count) == 0) {
            printf("Official name: %s\n", official);
            printf("Alias name:\n");
            for (int i = 0; i < alias_count; ++i) {
                printf("%s\n", aliases[i]);
            }
            vt_check(input, 1);
            free(official);
            for (int i = 0; i < alias_count; ++i) free(aliases[i]);
            free(aliases);
        } else {
            printf("Not found information\n");
            curl_global_cleanup();
            return 0;
        }
    } else {
        // domain
        // If the input consists only of digits and dots but is NOT a strict IPv4
        // (e.g. "1.2.3"), then refuse to treat it as a domain to avoid getaddrinfo
        // interpreting such strings as numeric IPv4 in historical inet_aton style
        // (which can map "1.2.3" -> "1.2.0.3"). Per spec for this task we want
        // inputs with fewer than 3 dots to be considered invalid and print
        // "Not found information".
        int only_digits_dots = 1;
        for (const char *p = input; *p; ++p) {
            if (! (isdigit((unsigned char)*p) || *p == '.')) { only_digits_dots = 0; break; }
        }
        if (only_digits_dots && !is_valid_ipv4(input)) {
            printf("Not found information\n");
            curl_global_cleanup();
            return 0;
        }
        char **ips = NULL; int count = 0;
        if (resolve_domain(input, &ips, &count) == 0) {
            if (count > 0) {
                printf("Official IP: %s\n", ips[0]);
                printf("Alias IP:\n");
                for (int i = 1; i < count; ++i) {
                    printf("%s\n", ips[i]);
                }
            } else {
                printf("Not found information\n");
                curl_global_cleanup();
                return 0;
            }
            vt_check(input, 0);
            // Crawl and save CSVs
            crawl_and_save(input);
            for (int i = 0; i < count; ++i) free(ips[i]);
            free(ips);
        } else {
            printf("Not found information\n");
            curl_global_cleanup();
            return 0;
        }
    }

    curl_global_cleanup();
    return 0;
}
