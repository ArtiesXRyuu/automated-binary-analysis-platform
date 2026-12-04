#if defined(_MSC_VER)
#define BENCH_NOINLINE __declspec(noinline)
#else
#define BENCH_NOINLINE __attribute__((noinline))
#endif

BENCH_NOINLINE int benchmark_branch(int value) {
    if (value < 4)
        return value + 17;
    return value - 3;
}

int main(int argc, char **argv) {
    (void)argv;
    return benchmark_branch(argc);
}
