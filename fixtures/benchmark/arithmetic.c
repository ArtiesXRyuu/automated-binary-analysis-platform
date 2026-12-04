#if defined(_MSC_VER)
#define BENCH_NOINLINE __declspec(noinline)
#else
#define BENCH_NOINLINE __attribute__((noinline))
#endif

BENCH_NOINLINE int benchmark_arithmetic(int value) {
    return (value % 29) * 7 + 11;
}

int main(int argc, char **argv) {
    (void)argv;
    return benchmark_arithmetic(argc);
}
