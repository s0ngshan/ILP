#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "PE_Reader.h"
#include "Packer.h"

int main(int argc, char *argv[]) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <input.exe> <output.exe>\n",argv[0]);
        return EXIT_FAILURE;
    }

    const char *input_path = argv[1];
    const char *output_path = argv[2];

    printf("Input: %s\n",input_path);

    PE_File file = {0};
    if (pe_read_file(input_path,&file) != EXIT_SUCCESS){
        return EXIT_FAILURE;
    }

    printf("Size: %zu bytes\n",file.size);

    PE32_Info info = {0};
    PE32_Info output_info = {0};
    PE_File output = {0};
    PE_File stub = {0};
    Packer_Compressed_Set compressed = {0};
    PE_File payload = {0};

    /* 解析原文件 */
    int result = pe_parse32(&file, &info);

    if (result != EXIT_SUCCESS) {
        goto cleanup;
    }

    /* 读取 NASM 生成的机器码模板 */
    result = pe_read_file(".\\src\\stub.bin", &stub);

    if (result != EXIT_SUCCESS) {
        goto cleanup;
    }

    /* 当前阶段使用固定的 5 字节跳转模板 */
    if (stub.size != 5 || stub.data[0] != 0xE9) {
        fprintf(stderr, "Invalid jump Stub template\n");
        result = EXIT_FAILURE;
        goto cleanup;
    }

    /* 添加模板，修补跳转，并更新入口和节属性 */
    result = packer_add_stub(&file, &info, &stub, &output);

    if (result != EXIT_SUCCESS) {
        goto cleanup;
    }

    /* 重新解析输出 */
    result = pe_parse32(&output, &output_info);

    if (result != EXIT_SUCCESS) {
        goto cleanup;
    }

    result = packer_prepare_section(&file,&info,&compressed);

    if (result != EXIT_SUCCESS) {
        goto cleanup;
    }

    printf("Prepared %zu compressed sections\n", compressed.count);

    result = packer_build_payload(&output_info, &stub, &compressed, &payload);

    if (result != EXIT_SUCCESS) {
        goto cleanup;
    }

    printf("Payload built: %zu bytes\n", payload.size);

    /* 节数量仍然应增加一个 */
    if (output_info.file_header.NumberOfSections !=
            info.file_header.NumberOfSections + 1) {
        fprintf(stderr, "Unexpected section count\n");
        result = EXIT_FAILURE;
        goto cleanup;
    }

    /* 新增节是节表最后一个条目 */
    IMAGE_SECTION_HEADER section;

    size_t position =
        output_info.section_table_offset
        + (size_t)info.file_header.NumberOfSections * sizeof(section);

    memcpy(&section, output.data + position, sizeof(section));

    /* 确认新节至少包含完整的 Stub */
    size_t raw_offset = section.PointerToRawData;

    if (section.SizeOfRawData < stub.size ||
        raw_offset > output.size ||
        stub.size > output.size - raw_offset) {
        fprintf(stderr, "Invalid Stub range\n");
        result = EXIT_FAILURE;
        goto cleanup;
    }

    /* 新入口应指向新节，且新节必须可执行 */
    if (memcmp(section.Name, ".ILP\0\0\0\0", 8) != 0 ||
        output_info.optional_header.AddressOfEntryPoint !=
            section.VirtualAddress ||
        (section.Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0 ||
        output.data[raw_offset] != 0xE9) {
        fprintf(stderr, "Invalid Stub section or entry point\n");
        result = EXIT_FAILURE;
        goto cleanup;
    }

    printf("Stub added and basic checks passed\n");
    printf("Output size: %zu bytes\n", output.size);

    result = pe_write_file(output_path, &output);

    if (result != EXIT_SUCCESS) {
        goto cleanup;
    }

    printf("Saved: %s\n", output_path);

cleanup:
    pe_free_file(&stub);
    pe_free_file(&output);
    pe_free_file(&file);
    packer_free_section(&compressed);
    pe_free_file(&payload);

    return result;
}