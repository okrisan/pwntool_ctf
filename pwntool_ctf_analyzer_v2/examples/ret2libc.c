#include <stdio.h>
#include <unistd.h>

/* Gadget esplicito per rendere riproducibile il laboratorio amd64. */
__attribute__((naked, used)) void pop_rdi_ret(void) {
    __asm__ volatile("pop %rdi; ret");
}

static void vulnerable(void) {
    char buffer[64];
    puts("Send input:");
    /* BUG didattico: overflow intenzionale per esercitazione CTF. */
    (void)read(STDIN_FILENO, buffer, 256);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    vulnerable();
    puts("Returned to main.");
    return 0;
}
