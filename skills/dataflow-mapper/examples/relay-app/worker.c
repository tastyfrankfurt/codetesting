/* Third sample target: relay worker. Deliberately vulnerable. Never build or run it. */
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char *g_buf;
static long g_hits;
static long g_hits_safe;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile sig_atomic_t g_stop;

static void on_hup(int sig) {
    printf("reload on signal %d\n", sig);
    free(g_buf);
    g_buf = NULL;
}

static void on_term(int sig) {
    (void)sig;
    g_stop = 1;
}

static void *count_hits(void *arg) {
    (void)arg;
    for (int i = 0; i < 100000; i++) {
        g_hits++;
    }
    return NULL;
}

static void *count_hits_safe(void *arg) {
    (void)arg;
    for (int i = 0; i < 100000; i++) {
        pthread_mutex_lock(&g_lock);
        g_hits_safe++;
        pthread_mutex_unlock(&g_lock);
    }
    return NULL;
}

int main(void) {
    pthread_t a, b, c, d;
    g_buf = malloc(4096);
    signal(SIGHUP, on_hup);
    signal(SIGTERM, on_term);
    pthread_create(&a, NULL, count_hits, NULL);
    pthread_create(&b, NULL, count_hits, NULL);
    pthread_create(&c, NULL, count_hits_safe, NULL);
    pthread_create(&d, NULL, count_hits_safe, NULL);
    while (!g_stop) {
        if (g_buf) {
            strcpy(g_buf, "relay");
        }
        sleep(1);
    }
    pthread_join(a, NULL);
    pthread_join(b, NULL);
    pthread_join(c, NULL);
    pthread_join(d, NULL);
    return 0;
}
