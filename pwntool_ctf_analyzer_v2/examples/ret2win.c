/* Challenge volutamente vulnerabile per laboratorio locale.
 * Compilare solo in VM/container usa-e-getta, mai installare come servizio.
 */
#include <stdio.h>
#include <unistd.h>

__attribute__((noinline)) void win(void) {
    puts("[+] Congratulazioni: hai raggiunto win()!");
}

__attribute__((noinline)) void vuln(void) {
    char buffer[64];
    puts("Inserisci il payload:");
    (void)read(STDIN_FILENO, buffer, 256); /* Overflow intenzionale per CTF. */
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    vuln();
    return 0;
}
