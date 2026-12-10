#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
    PE32_Info output_info = {0};
    PE_File output = {0};

    const unsigned char payload[] = {0x11, 0x22, 0x33, 0x44};

    int result = pe_parse32(&file, &info);

    if (result != EXIT_SUCCESS) {
        goto cleanup;
    }

    /* 函数内部已经包含节头空间检查和布局计算 */
    result = packer_add_section(
        &file, &info,
        payload, sizeof(payload),
        &output
    );

    if (result != EXIT_SUCCESS) {
        goto cleanup;
    }

    /* 重新解析输出，检查新增的 PE 结构 */
    result = pe_parse32(&output, &output_info);

    if (result != EXIT_SUCCESS) {
        goto cleanup;
    }

    if (output_info.file_header.NumberOfSections !=
            info.file_header.NumberOfSections + 1 ||
        output_info.optional_header.AddressOfEntryPoint !=
            info.optional_header.AddressOfEntryPoint) {
        fprintf(stderr, "Unexpected section count or entry point\n");
        result = EXIT_FAILURE;
        goto cleanup;
    }

    /* 新增的是最后一个节头 */
    IMAGE_SECTION_HEADER section;

    size_t position =
        output_info.section_table_offset
        + (size_t)info.file_header.NumberOfSections * sizeof(section);

    memcpy(&section, output.data + position, sizeof(section));

    /* 先检查范围，再比较新节内容 */
    size_t raw_offset = section.PointerToRawData;

    if (section.SizeOfRawData < sizeof(payload) ||
        raw_offset > output.size ||
        sizeof(payload) > output.size - raw_offset) {
        fprintf(stderr, "Invalid payload range\n");
        result = EXIT_FAILURE;
        goto cleanup;
    }

    if (memcmp(section.Name, ".ILP\0\0\0\0", 8) != 0 ||
        memcmp(output.data + raw_offset, payload, sizeof(payload)) != 0) {
        fprintf(stderr, "Section name or payload mismatch\n");
        result = EXIT_FAILURE;
        goto cleanup;
    }

    printf("Section added and verified in memory\n");
    printf("Output size: %zu bytes\n", output.size);

    cleanup:
    pe_free_file(&output);
    pe_free_file(&file);

    return result;
}