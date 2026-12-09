#include <stdio.h>
#include <stdlib.h>
#include "PE_Reader.h"
#include "Packer.h"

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
        
        size_t new_header_offset = 0;

        result = packer_check_header_space(&file,&info,&new_header_offset);

        if (result == EXIT_SUCCESS){
            printf("New section header offset: 0x%zX\n",new_header_offset);
        }

        Packer_Layout layout = {0};

        result = packer_plan_section(&file,&info,5,&layout);

        if (result == EXIT_SUCCESS){
            printf("New section raw offset: 0x%lx\n",(unsigned long)layout.raw_offset);
            printf("New section raw size:   0x%lx\n",(unsigned long)layout.raw_size);
            printf("New section RVA:        0x%lx\n",(unsigned long)layout.rva);
            printf("New SizeOfImage:        0x%lx\n",(unsigned long)layout.image_size);
            printf("Output size:            %zu bytes\n",layout.output_size);
        }
    }

    pe_free_file(&file);

    return result;
}