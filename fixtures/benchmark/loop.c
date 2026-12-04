#if defined(_MSC_VER)
#define BENCH_NOINLINE __declspec(noinline)
#else
#define BENCH_NOINLINE __attribute__((noinline))
#endif

BENCH_NOINLINE int benchmark_loop(int value) {
    int total = 0;
    for (int i = 0; i < value % 31; ++i)
        total += i;
    return total;
}

int main(int argc, char **argv) {
    (void)argv;
    return benchmark_loop(argc);
}
