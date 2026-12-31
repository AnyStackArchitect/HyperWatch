// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

/* HyperWatch finite first-initialization metadata codec. AGPL-3.0-only.
 * Format validation is never a native grant. The actual held journal descriptor
 * and same-object protected path custody are required independently. */
#ifndef HYPERWATCH_TLS_INITIALIZE_JOURNAL_H
#define HYPERWATCH_TLS_INITIALIZE_JOURNAL_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct hw_journal_parser {const unsigned char* bytes;size_t size,pos;};
static int hw_journal_literal(struct hw_journal_parser* input,const char* value) {
    size_t length=strlen(value);
    if(length>input->size-input->pos || memcmp(input->bytes+input->pos,value,length))return 0;
    input->pos+=length;return 1;
}
static int hw_journal_hex(struct hw_journal_parser* input,size_t length) {
    if(length>input->size-input->pos)return 0;
    for(size_t i=0;i<length;i++) {
        unsigned char c=input->bytes[input->pos+i];
        if(!((c>='0' && c<='9') || (c>='a' && c<='f')))return 0;
    }
    input->pos+=length;return 1;
}
static int hw_journal_uuid(struct hw_journal_parser* input) {
    if(input->size-input->pos<36)return 0;
    const unsigned char* text=input->bytes+input->pos;
    for(size_t i=0;i<36;i++) {
        if(i==8 || i==13 || i==18 || i==23) {if(text[i]!='-')return 0;}
        else if(!((text[i]>='0' && text[i]<='9') || (text[i]>='a' && text[i]<='f')))return 0;
    }
    if(text[14]!='4' || (text[19]!='8' && text[19]!='9' && text[19]!='a' && text[19]!='b'))return 0;
    input->pos+=36;return 1;
}
static int hw_journal_sid(struct hw_journal_parser* input) {
    if(!hw_journal_literal(input,"S-1-5-21-"))return 0;
    for(int part=0;part<4;part++) {
        if(input->pos==input->size || input->bytes[input->pos]<'1' || input->bytes[input->pos]>'9')return 0;
        uint64_t value=0;size_t count=0;
        while(input->pos<input->size && input->bytes[input->pos]>='0' && input->bytes[input->pos]<='9') {
            value=value*10+(uint64_t)(input->bytes[input->pos++]-'0');
            if(++count>10 || value>UINT32_MAX)return 0;
        }
        if(part==3) {if(value<1000)return 0;}
        else if(!hw_journal_literal(input,"-"))return 0;
    }
    return 1;
}
static int hw_journal_valid(const unsigned char* bytes,size_t size) {
    if(bytes==NULL || size==0 || size>4096)return 0;
    struct hw_journal_parser input={bytes,size,0};
    return hw_journal_literal(&input,"{\"installation\":{\"bundleSha256\":\"")
        && hw_journal_hex(&input,64)
        && hw_journal_literal(&input,"\",\"formatVersion\":1,\"installationId\":\"")
        && hw_journal_uuid(&input)
        && hw_journal_literal(&input,"\",\"packageVersion\":\"1.3.7\",\"runGid\":10001,\"runUid\":10001,\"schemaVersion\":9,\"sourceCommit\":\"")
        && hw_journal_hex(&input,40)
        && hw_journal_literal(&input,"\",\"sourceTree\":\"")
        && hw_journal_hex(&input,40)
        && hw_journal_literal(&input,"\",\"windowsOwnerSid\":\"")
        && hw_journal_sid(&input)
        && hw_journal_literal(&input,"\"},\"keyGeneration\":\"")
        && hw_journal_uuid(&input)
        && hw_journal_literal(&input,"\",\"nonce\":\"")
        && hw_journal_hex(&input,64)
        && hw_journal_literal(&input,"\",\"operationId\":\"")
        && hw_journal_uuid(&input)
        && hw_journal_literal(&input,"\",\"phase\":\"intent\"}\n")
        && input.pos==input.size;
}
#endif
