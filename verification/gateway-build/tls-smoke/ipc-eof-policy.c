// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

/* TEST ONLY: actual patched forwarding function below. Every parser, TLS,
 * IPC write/shutdown and fatal-exit operation is an explicit fake. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <setjmp.h>
#define SHUT_WR 1
#define CHECK(value) do {checks++;if(!(value)){fprintf(stderr,"check failed at %d\n",__LINE__);exit(2);}} while(0)
typedef struct {int value;} guac_socket;
typedef struct {int value;} guac_parser;
typedef struct {int fd;guac_parser* parser;guac_socket* socket;} guacd_connection_io_thread_params;
static int checks,expected_fd,parser_calls,read_calls,writes,frees,shutdowns,aborts;
static int fail_write,terminal_read,shutdown_error;static jmp_buf fatal;
static guac_parser parser;static guac_socket socket_value;
static int guac_parser_shift(guac_parser* actual,char* buffer,size_t count){
    CHECK(actual==&parser);CHECK(count==8192);parser_calls++;
    if(parser_calls>2) {return 0;}
    memset(buffer,'P',3);return 3;
}
static void guac_parser_free(guac_parser* actual){CHECK(actual==&parser);CHECK(frees==0);frees++;}
static int guac_socket_read(guac_socket* actual,char* buffer,size_t count){
    CHECK(actual==&socket_value);CHECK(count==8192);CHECK(frees==1);CHECK(shutdowns==0);read_calls++;
    if(read_calls>2) {return terminal_read;}
    memset(buffer,'N',5);return 5;
}
static int __write_all(int fd,char* buffer,int length){
    CHECK(fd==expected_fd);CHECK(shutdowns==0);writes++;
    CHECK(length==(writes<=2?3:5));CHECK(buffer[0]==(writes<=2?'P':'N'));
    return writes==fail_write?-1:length;
}
static int shutdown(int fd,int how){
    CHECK(fd==expected_fd);CHECK(how==SHUT_WR);CHECK(frees==1);CHECK(shutdowns==0);shutdowns++;
    if(shutdown_error){errno=shutdown_error;return -1;}return 0;
}
static void fake_abort(void){aborts++;longjmp(fatal,1);}
#define abort fake_abort
/* ACTUAL_PRIVATE_IPC_EOF_WRITER */
#undef abort
int main(void){
    volatile int fd_index,failed,terminal,error;
    for(fd_index=0;fd_index<2;fd_index++)for(failed=0;failed<=4;failed++)
    for(terminal=0;terminal<2;terminal++)for(error=0;error<3;error++){
        expected_fd=fd_index==0?71:913;parser_calls=read_calls=writes=frees=shutdowns=aborts=0;
        fail_write=failed;terminal_read=terminal==0?0:-1;shutdown_error=error==0?0:error==1?ENOTCONN:EBADF;
        guacd_connection_io_thread_params params={expected_fd,&parser,&socket_value};
        if(setjmp(fatal)==0)CHECK(guacd_connection_write_thread(&params)==NULL);
        CHECK(shutdowns==1);CHECK(frees==1);CHECK(aborts==(error==2?1:0));
        CHECK(writes==(failed==0?4:failed));
        CHECK(parser_calls==(failed>0 && failed<=2?failed:3));
        CHECK(read_calls==(failed>0 && failed<=2?0:failed==3?1:failed==4?2:3));
    }
    printf("PASS_PRIVATE_IPC_EOF_POLICY_%d\n",checks);return 0;
}
