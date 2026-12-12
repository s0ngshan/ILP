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
    Packer_Import_Layout imports = {0};

    /* 解析原文件 */
    int result = pe_parse32(&file, &info);
    
    if (result != EXIT_SUCCESS) {
        goto cleanup;
    }

    result = packer_check_target_features(&info);
    if (result != EXIT_SUCCESS) {
        goto cleanup;
    }

    result = packer_check_section_layout(&file, &info);
    if (result != EXIT_SUCCESS) {
        goto cleanup;
    }


    /* 读取 NASM 生成的机器码模板 */
    result = pe_read_file(".\\src\\stub.bin", &stub);

    if (result != EXIT_SUCCESS) {
        goto cleanup;
    }

    /* 当前 NASM Stub 的结尾约定为四字节对齐 */
    if (stub.data == NULL ||
        stub.size == 0 ||
        (stub.size & 3u) != 0) {
        fprintf(stderr, "Invalid Stub size or alignment\n");
        result = EXIT_FAILURE;
        goto cleanup;
    }

    // /* 添加模板，修补跳转，并更新入口和节属性 */
    // result = packer_add_stub(&file, &info, &stub, &output);

    // if (result != EXIT_SUCCESS) {
    //     goto cleanup;
    // }

    // /* 重新解析输出 */
    // result = pe_parse32(&output, &output_info);

    // if (result != EXIT_SUCCESS) {
    //     goto cleanup;
    // }

    result = packer_prepare_section(&file,&info,&compressed);

    if (result != EXIT_SUCCESS) {
        goto cleanup;
    }

    printf("Prepared %zu compressed sections\n", compressed.count);

    result = packer_build_payload(&info,&stub,&compressed,&payload,&imports);

    if (result != EXIT_SUCCESS) {
        goto cleanup;
    }

    printf("Payload built: %zu bytes\n", payload.size);

    Packer_Layout layout = {0};

    result = packer_plan_section(&file,&info,payload.size,&layout);

    if (result != EXIT_SUCCESS) {
        goto cleanup;
    }

    uint64_t meta_offset64 = ((uint64_t)stub.size + 3u) & ~UINT64_C(3);  // 向上对齐到4的倍数

    if (meta_offset64 > payload.size){
        fprintf(stderr,"Stub size exceeds payload size\n");
        result = EXIT_FAILURE;
        goto cleanup;
    }

    size_t meta_offset = (size_t)meta_offset64;

    if (sizeof(ILP_Pack_Header) > payload.size - meta_offset){
        fprintf(stderr,"Payload too small for header\n");
        result = EXIT_FAILURE;
        goto cleanup;
    }

    ILP_Pack_Header header;
    memcpy(&header,payload.data + meta_offset,sizeof(header));

    header.stub_rva = layout.rva;

    result = packer_write_bootstrap_imports(&payload,&imports,layout.rva,&header);

    if (result != EXIT_SUCCESS) {
        goto cleanup;
    }

    memcpy(payload.data + meta_offset,&header,sizeof(header));

    result = packer_add_section(&file,&info,payload.data,payload.size,&output);

    if (result != EXIT_SUCCESS) {
        goto cleanup;
    }

    /* 新增节头位于原节表末尾 */
    size_t stub_section_offset =
        info.section_table_offset
        + (size_t)info.file_header.NumberOfSections
        * sizeof(IMAGE_SECTION_HEADER);

    IMAGE_SECTION_HEADER stub_section;
    memcpy(
        &stub_section,
        output.data + stub_section_offset,
        sizeof(stub_section)
    );

    /*
    * 当前 .ILP 同时保存代码、数据和启动 IAT。
    * 第一轮集成使用可读、可写、可执行属性。
    */
    stub_section.Characteristics =
        IMAGE_SCN_CNT_CODE |
        IMAGE_SCN_CNT_INITIALIZED_DATA |
        IMAGE_SCN_MEM_READ |
        IMAGE_SCN_MEM_WRITE |
        IMAGE_SCN_MEM_EXECUTE;

    IMAGE_OPTIONAL_HEADER32 optional_header;
    memcpy(
        &optional_header,
        output.data + info.optional_header_offset,
        sizeof(optional_header)
    );

    /* 这些目录字段需要实际出现在可选头声明中 */
    if (optional_header.NumberOfRvaAndSizes <=
            IMAGE_DIRECTORY_ENTRY_IAT) {
        fprintf(stderr, "Required data directory slots are missing\n");
        result = EXIT_FAILURE;
        goto cleanup;
    }

    /* 新入口从 .ILP 开头的 NASM Stub 开始 */
    optional_header.AddressOfEntryPoint = layout.rva;

    /* 加载器先解析 Stub 使用的启动导入表 */
    optional_header.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT]
        .VirtualAddress = layout.rva + imports.descriptors_offset;

    optional_header.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT]
        .Size = (DWORD)(2u * sizeof(IMAGE_IMPORT_DESCRIPTOR));

    optional_header.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT]
        .VirtualAddress = layout.rva + imports.iat_offset;

    optional_header.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT]
        .Size = (DWORD)(
            (PACKER_BOOTSTRAP_API_COUNT + 1u) * sizeof(uint32_t)
        );

    optional_header.CheckSum = 0;

    memcpy(
        output.data + stub_section_offset,
        &stub_section,
        sizeof(stub_section)
    );

    memcpy(
        output.data + info.optional_header_offset,
        &optional_header,
        sizeof(optional_header)
    );

    result = pe_parse32(&output, &output_info);

    if (result != EXIT_SUCCESS) {
        goto cleanup;
    }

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

    if (section.SizeOfRawData < payload.size ||
        raw_offset > output.size ||
        payload.size > output.size - raw_offset) {
        fprintf(stderr, "Invalid Stub range\n");
        result = EXIT_FAILURE;
        goto cleanup;
    }

    /* 新入口应指向新节，且新节必须可执行 */
    if (memcmp(section.Name, ".ILP\0\0\0\0", 8) != 0 ||
        section.VirtualAddress != layout.rva ||
        section.Misc.VirtualSize != (DWORD)payload.size ||
        (section.Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0 ||
        output_info.optional_header.AddressOfEntryPoint != layout.rva) {
        fprintf(stderr, "Invalid payload section or entry point\n");
        result = EXIT_FAILURE;
        goto cleanup;
    }

    printf("Payload section added and basic checks passed\n");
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