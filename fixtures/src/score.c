int classify(int n) {
    if (n < 0) return -1;
    if (n >= 10) return 2;
    return 1;
}

int sum_small(void) {
    int total = 0;
    for (int i = 0; i < 4; ++i) total += i;
    return total;
}

int main(void) {
    return classify(sum_small()) == 1 ? 0 : 1;
}
