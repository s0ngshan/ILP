#ifndef ILP_PACK_FORMAT_H
#define ILP_PACK_FORMAT_H

#include <stdint.h>

#define ILP_PACK_MAGIC UINT32_C(0x31504C49)  // "ILP1"
#define ILP_PACK_VERSION UINT32_C(1)

// 单压缩节对应记录
typedef struct {
    uint32_t source_offset;      // 压缩流相对`.ILP`开头的偏移
    uint32_t compressed_size;    // 压缩字节数
    uint32_t destination_rva;    // 原节RVA
    uint32_t original_size;      // 要恢复的原始字节数
    uint32_t characteristics;    // 原节属性
} ILP_Section_Record;

// 整个压缩数据包说明
typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t header_size;

    uint32_t stub_rva;           // .ILP起始RVA
    uint32_t original_entry_rva; // 原入口RVA 
    uint32_t section_count;      // 压缩记录数量

    uint32_t records_offset;     // 记录数组相对.ILP的偏移
    uint32_t payload_size;       // 有效payload总长度

    uint32_t original_import_rva;
    uint32_t original_import_size;
    uint32_t original_image_size;

    uint32_t virtual_protect_iat;
    uint32_t load_library_iat;
    uint32_t get_proc_address_iat;
    uint32_t flush_cache_iat;
    uint32_t exit_process_iat;
} ILP_Pack_Header;

_Static_assert(sizeof(ILP_Section_Record) == 20,"Unexpected section record layout");

_Static_assert(sizeof(ILP_Pack_Header) == 64,"Unexpected pack header layout");

#endif