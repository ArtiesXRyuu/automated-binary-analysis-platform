/* Static-analysis fixture for recursion, repeated calls and an indirect call. */
static volatile int adjustment = 2;

static int accumulate(int value)
{
    if (value <= 0) {
        return adjustment;
    }
    return value + accumulate(value - 1);
}

static int invoke(int (*callback)(int), int value)
{
    return callback(value);
}

int main(void)
{
    int first = accumulate(2);
    int second = accumulate(3);
    return first + second + invoke(accumulate, 1);
}
