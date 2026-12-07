#include <stdio.h>
#include <stdlib.h>
#include "PE_Reader.h"

int main(int argc, char *argv[]) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <input.exe>\n",argv[0]);
        return EXIT_FAILURE;
    }

    const char *input_path = argv[1];

    printf("Input: %s\n",input_path);

    PE_File file = {0};
    if (pe_read_file(input_path,&file) != EXIT_SUCCESS){
        return EXIT_FAILURE;
    }

    printf("Size: %zu bytes\n",file.size);

    PE32_Info info = {0};
    
    int result = pe_parse32(&file,&info);

    if (result == EXIT_SUCCESS){
        printf("Entry from parsed result: 0x%lx\n",
            (unsigned long)info.optional_header.AddressOfEntryPoint);
    }

    pe_free_file(&file);

    return result;
}