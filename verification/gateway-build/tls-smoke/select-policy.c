// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

/* TEST ONLY. Production wrapper is inserted from actual patched upstream.
 * All SSL, PID and descriptor-wait operations below are explicit fakes. */
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
typedef struct {void* ssl;} guac_socket_ssl_data;
typedef struct {guac_socket_ssl_data base;int process;} hw_tls_socket_data;
typedef struct {void* data;} guac_socket;
static int pending,ssl_calls,wait_calls,wait_result,last_timeout,checks;
static int guac_error;
static const char* guac_error_message;
#define GUAC_STATUS_INTERNAL_ERROR 7
#define CHECK(value) do {checks++;if(!(value))abort();} while(0)
static int getpid(void){return 37;}
static int SSL_pending(void* ssl){CHECK(ssl==(void*)&checks);ssl_calls++;return pending;}
static int __guac_socket_ssl_select_handler(guac_socket* socket,int timeout){
    CHECK(socket!=NULL);wait_calls++;last_timeout=timeout;return wait_result;
}
/* ACTUAL_PRIVATE_SELECT_WRAPPER */
int main(void){
    hw_tls_socket_data owned={{(void*)&checks},37};guac_socket socket={&owned};
    const int ready[]={1,16,INT_MAX};
    for(unsigned int i=0;i<sizeof(ready)/sizeof(ready[0]);i++){
        pending=ready[i];ssl_calls=wait_calls=0;
        CHECK(hw_tls_buffered_select(&socket,12345)==1);CHECK(ssl_calls==1);CHECK(wait_calls==0);
    }
    const int no_ready[]={0,-1};
    for(unsigned int i=0;i<sizeof(no_ready)/sizeof(no_ready[0]);i++)for(int result=-1;result<=1;result++){
        pending=no_ready[i];wait_result=result;ssl_calls=wait_calls=0;last_timeout=-999;
        CHECK(hw_tls_buffered_select(&socket,54321)==result);CHECK(ssl_calls==1);CHECK(wait_calls==1);CHECK(last_timeout==54321);
    }
    owned.process=99;owned.base.ssl=NULL;ssl_calls=wait_calls=0;
    CHECK(hw_tls_buffered_select(&socket,777)==-1);CHECK(ssl_calls==0);CHECK(wait_calls==0);
    CHECK(guac_error==GUAC_STATUS_INTERNAL_ERROR);CHECK(guac_error_message!=NULL);
    printf("PASS_PRIVATE_TLS_BUFFERED_SELECT_POLICY_%d\n",checks);return 0;
}
