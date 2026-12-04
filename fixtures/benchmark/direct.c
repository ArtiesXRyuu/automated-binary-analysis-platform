#if defined(_MSC_VER)
#define BENCH_NOINLINE __declspec(noinline)
#else
#define BENCH_NOINLINE __attribute__((noinline))
#endif

BENCH_NOINLINE int benchmark_step(int value) {
    return value % 17 + 3;
}

BENCH_NOINLINE int benchmark_direct(int value) {
    return benchmark_step(value) + benchmark_step(value / 2);
}

int main(int argc, char **argv) {
    (void)argv;
    return benchmark_direct(argc);
}
