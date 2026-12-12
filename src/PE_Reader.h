#ifndef ILP_PE_READER_H
#define ILP_PE_READER_H

#include <stddef.h>
#include <windows.h>
#include <stdint.h>

typedef struct {
    unsigned char *data;
    size_t size;
} PE_File;

typedef struct {
    size_t file_header_offset;
    size_t optional_header_offset;
    size_t section_table_offset;

    IMAGE_FILE_HEADER file_header;
    IMAGE_OPTIONAL_HEADER32 optional_header;
} PE32_Info;

typedef struct {
    size_t file_offset;      /* 对应的文件偏移 */
    size_t available;        /* 到当前节原始数据末尾的剩余字节数 */
    size_t section_index;    /* 所属节的索引 */
} PE_Rva_View;

int pe_read_file(const char *path, PE_File *file);            // 文件读入内存，记录数据指针及文件大小

void pe_free_file(PE_File *file);                             // 释放内存

// int pe_print_info(const PE_File *file);                       // 验证PE，打印基本信息

int pe_parse32(const PE_File *file,PE32_Info *info);          // 解析并输出

int pe_write_file(const char *path,const PE_File *file);      // 写入文件

int pe_rva_to_file(
    const PE_File *file,
    const PE32_Info *info,
    uint32_t rva,
    size_t required_size,
    PE_Rva_View *view
);

#endif















