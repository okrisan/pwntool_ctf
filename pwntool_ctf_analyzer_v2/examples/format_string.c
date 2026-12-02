#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Challenge volutamente vulnerabile: printf(user_input) interpreta i formati. */
volatile unsigned int unlocked = 0;
static const unsigned int MAGIC = 0xCAFE;

int main(void) {
    char input[256];
    setvbuf(stdout, NULL, _IONBF, 0);
    puts("Pwntool format-string lab");
    puts("Inserisci una stringa di formato:");
    if (!fgets(input, sizeof(input), stdin)) {
        return 1;
    }

    /* BUG didattico: l'input dell'utente viene usato come format string. */
    printf(input);
    putchar('\n');

    if (unlocked == MAGIC) {
        puts("[+] Condizione didattica raggiunta: flag{format_string_lab}");
    } else {
        puts("[-] Condizione non raggiunta.");
    }
    return 0;
}
