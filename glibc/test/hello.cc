#include <grp.h>
#include <iconv.h>
#include <netdb.h>
#include <omp.h>
#include <pwd.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <string>

static int fail(const char *what) {
    std::printf("FAIL %s\n", what);
    return 1;
}

int main() {
    std::atomic<int> n{0};
#pragma omp parallel num_threads(4)
    n++;
    if (n != 4) return fail("openmp");

    struct passwd *pw = getpwuid(65532);
    if (!pw || std::string(pw->pw_name) != "nonroot") return fail("nss passwd");
    if (getuid() != 65532) return fail("runs as nonroot");

    setenv("TZ", "Asia/Tokyo", 1);
    tzset();
    time_t t = 0;
    struct tm tm;
    localtime_r(&t, &tm);
    if (tm.tm_hour != 9) return fail("zoneinfo");

    iconv_t cd = iconv_open("UTF-8", "ISO-8859-1");
    if (cd == (iconv_t)-1) return fail("iconv");
    iconv_close(cd);

    struct addrinfo *ai = nullptr;
    if (getaddrinfo("localhost", nullptr, nullptr, &ai) != 0) return fail("getaddrinfo localhost");
    freeaddrinfo(ai);

    if (access("/etc/ssl/certs/ca-certificates.crt", R_OK) != 0) return fail("ca bundle");
    if (access("/bin/sh", F_OK) == 0) return fail("no shell");

    std::printf("ok glibc, libstdc++, libgomp, nss, zoneinfo, iconv\n");
    return 0;
}
