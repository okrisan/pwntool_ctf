#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct note {
    char text[48];
};

/* Challenge didattica: selezionare 'uaf' oppure 'double-free'. */
int main(int argc, char **argv) {
    struct note *item = malloc(sizeof(*item));
    if (!item) {
        perror("malloc");
        return 1;
    }
    strcpy(item->text, "contenuto iniziale allocato nell'heap");
    printf("oggetto=%p contenuto=%s\n", (void *)item, item->text);

    free(item);
    puts("oggetto liberato");

    if (argc > 1 && strcmp(argv[1], "double-free") == 0) {
        /* BUG didattico: seconda free sullo stesso puntatore. */
        free(item);
        puts("seconda free completata (dipende dall'allocatore)");
    } else {
        /* BUG didattico: lettura tramite puntatore non più valido. */
        printf("lettura UAF: %s\n", item->text);
    }

    return 0;
}
