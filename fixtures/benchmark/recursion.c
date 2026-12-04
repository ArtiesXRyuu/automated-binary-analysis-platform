#if defined(_MSC_VER)
#define BENCH_NOINLINE __declspec(noinline)
#else
#define BENCH_NOINLINE __attribute__((noinline))
#endif

BENCH_NOINLINE unsigned benchmark_recursion(unsigned value) {
    if (value <= 1)
        return 1;
    return value * benchmark_recursion(value - 1);
}

int main(int argc, char **argv) {
    (void)argv;
    return (int)benchmark_recursion((unsigned)argc % 9);
}
