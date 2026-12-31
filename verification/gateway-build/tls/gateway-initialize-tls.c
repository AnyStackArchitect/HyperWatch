// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

/* HyperWatch 1.3.7/schema9 finite TLS first-initialization utility. AGPL-3.0-only.
 * No arguments, paths, credentials or crypto commands accepted. Root only.
 * stdin is the parent's actual read-capable held intent-journal descriptor.
 * Creates one absent private directory/eight absent files; never overwrites,
 * adopts, deletes, installs a service, starts a listener or claims native proof.
 * A partial/late result remains incomplete initialization requiring HOLD. */
#define _GNU_SOURCE 1
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pkcs12.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include "tls-initialize-journal.h"
#include "tls-initialize-effects.h"

extern char** environ;
static const char* names[8]={"client-password","guacd-client.der","guacd-client.p12",
    "guacd-server.der","guacd-server.key","web-password","web-server.der","web-server.p12"};
struct state {
    int parents[3],tls,files[8],ready[8],published,failed;
    struct stat parent_facts[3],journal_facts,tls_facts,file_facts[8];
    unsigned char journal[4096],file_digests[8][32],journal_digest[32];
    size_t journal_size;
    int64_t accepted,observed;
    EVP_PKEY* keys[3];X509* certificates[3];
    char passwords[2][65];
    OSSL_PROVIDER* provider;
};
static int64_t millis(void) {
    struct timespec now;
    if(clock_gettime(CLOCK_MONOTONIC,&now)!=0 || now.tv_sec<0 || now.tv_nsec<0 || now.tv_nsec>=1000000000L
            || (uint64_t)now.tv_sec>(uint64_t)(INT64_MAX/1000-1))return -1;
    return (int64_t)now.tv_sec*1000+now.tv_nsec/1000000L;
}
static int age(struct state* s) {
    return hw_init_observe(s->accepted,millis(),&s->observed,&s->failed);
}
static int retire(struct state* s,int* fd) {
    int actual=*fd;*fd=-1;
    if(actual>=0 && close(actual)!=0) {s->failed=1;return 0;}
    return 1;
}
static int no_acl(int fd) {
    errno=0;if(fgetxattr(fd,"system.posix_acl_access",NULL,0)>=0 || errno!=ENODATA)return 0;
    errno=0;return fgetxattr(fd,"system.posix_acl_default",NULL,0)<0 && errno==ENODATA;
}
static int same(const struct stat* a,const struct stat* b) {
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino && a->st_uid==b->st_uid && a->st_gid==b->st_gid
        && a->st_mode==b->st_mode && a->st_nlink==b->st_nlink && a->st_size==b->st_size
        && a->st_mtim.tv_sec==b->st_mtim.tv_sec && a->st_mtim.tv_nsec==b->st_mtim.tv_nsec
        && a->st_ctim.tv_sec==b->st_ctim.tv_sec && a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}
static int same_directory(const struct stat* before,const struct stat* current) {
    /* This utility intentionally changes its root/TLS namespace. Identity and
     * permissions never change; file contents are independently exact/fenced. */
    return before->st_dev==current->st_dev && before->st_ino==current->st_ino
        && before->st_uid==current->st_uid && before->st_gid==current->st_gid && before->st_mode==current->st_mode;
}
static int directory(int fd,struct stat* facts,int private,int published) {
    return fd>=0 && fstat(fd,facts)==0 && S_ISDIR(facts->st_mode) && facts->st_uid==0 && no_acl(fd)
        && (private?facts->st_gid==(published>=1?10001:0) && (facts->st_mode&07777)==(published==2?0750:0700)
            :facts->st_gid==0 && !(facts->st_mode&07022));
}
static int regular(int fd,struct stat* facts,size_t maximum,int allow_empty) {
    return fd>=0 && fstat(fd,facts)==0 && S_ISREG(facts->st_mode) && facts->st_uid==0
        && facts->st_gid==10001 && (facts->st_mode&07777)==0640 && facts->st_nlink==1
        && facts->st_size>=(allow_empty?0:1) && (uint64_t)facts->st_size<=maximum && no_acl(fd);
}
static int read_exact(struct state* s,int fd,unsigned char* bytes,size_t count) {
    size_t offset=0;
    while(offset<count) {
        if(!age(s))return 0;
        ssize_t part=pread(fd,bytes+offset,count-offset,(off_t)offset);
        if(part<0 && errno==EINTR)continue;
        if(part<=0 || (size_t)part>count-offset)return 0;
        offset+=(size_t)part;
    }
    unsigned char extra=0;ssize_t last;
    do {if(!age(s))return 0;last=pread(fd,&extra,1,(off_t)count);}while(last<0 && errno==EINTR);
    return last==0 && age(s);
}
static int digest(const unsigned char* bytes,size_t count,unsigned char output[32]) {
    unsigned int size=0;return EVP_Digest(bytes,count,output,&size,EVP_sha256(),NULL)==1 && size==32;
}
static int parent_proof(struct state* s) {
    static const char* parts[]={"/","etc","hyperwatch-gateway"};
    for(int i=0;i<3;i++) {
        struct stat held,fresh_facts;
        int fresh=i==0?open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)
            :openat(s->parents[i-1],parts[i],O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
        int valid=directory(s->parents[i],&held,0,0) && directory(fresh,&fresh_facts,0,0)
            && same_directory(&s->parent_facts[i],&held) && same(&held,&fresh_facts);
        if(!retire(s,&fresh) || !valid || !age(s))return 0;
    }
    if(s->tls>=0) {
        struct stat held,fresh_facts;
        int fresh=openat(s->parents[2],"tls",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
        int valid=directory(s->tls,&held,1,s->published) && directory(fresh,&fresh_facts,1,s->published)
            && same_directory(&s->tls_facts,&held) && same(&held,&fresh_facts);
        if(!retire(s,&fresh) || !valid || !age(s))return 0;
    }
    return 1;
}
static int journal_proof(struct state* s) {
    unsigned char bytes[4096];struct stat held,named;
    int fresh=openat(s->parents[2],".initialize-state",O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    int valid=regular(STDIN_FILENO,&held,4096,0) && regular(fresh,&named,4096,0)
        && same(&s->journal_facts,&held) && same(&held,&named)
        && read_exact(s,STDIN_FILENO,bytes,s->journal_size) && memcmp(bytes,s->journal,s->journal_size)==0;
    OPENSSL_cleanse(bytes,sizeof(bytes));
    return retire(s,&fresh) && valid && age(s);
}
static int file_proof(struct state* s,int index) {
    struct stat held,named;
    int fresh=openat(s->tls,names[index],O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    int valid=regular(s->files[index],&held,16384,0) && regular(fresh,&named,16384,0)
        && same(&s->file_facts[index],&held) && same(&held,&named);
    return retire(s,&fresh) && valid && age(s);
}
static int fence(struct state* s) {
    if(!age(s) || !parent_proof(s) || !journal_proof(s))return 0;
    for(int i=0;i<8;i++)if(s->ready[i] && !file_proof(s,i))return 0;
    return age(s);
}
static int exact_entries(struct state* s,int completed) {
    int fd=openat(s->parents[2],"tls",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if(fd<0)return 0;
    struct stat facts;
    if(!directory(fd,&facts,1,s->published) || !same_directory(&s->tls_facts,&facts)) {retire(s,&fd);return 0;}
    DIR* stream=fdopendir(fd);
    if(stream==NULL) {retire(s,&fd);return 0;}
    fd=-1;unsigned int seen=0;int valid=1,ended=0;
    for(int count=0;count<11;count++) {
        errno=0;struct dirent* entry=readdir(stream);
        if(entry==NULL) {ended=errno==0;break;}
        if(!strcmp(entry->d_name,".") || !strcmp(entry->d_name,".."))continue;
        int found=-1;
        for(int i=0;i<8;i++)if(!strcmp(entry->d_name,names[i]))found=i;
        if(!completed || found<0 || (seen&(1U<<(unsigned int)found))) {valid=0;break;}
        seen|=1U<<(unsigned int)found;
    }
    DIR* owned=stream;stream=NULL;
    if(closedir(owned)!=0) {s->failed=1;return 0;}
    return valid && ended && seen==(completed?255U:0U) && age(s);
}
struct leaf_operation {struct state* s;int index;};
static int leaf_fence(void* value) {
    struct leaf_operation* op=value;return fence(op->s);
}
static int leaf_create(void* value) {
    struct leaf_operation* op=value;
    op->s->files[op->index]=openat(op->s->tls,names[op->index],O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);
    return op->s->files[op->index]>=0;
}
static int leaf_validate_created(void* value) {
    struct leaf_operation* op=value;struct stat facts;
    return fstat(op->s->files[op->index],&facts)==0 && S_ISREG(facts.st_mode)
        && facts.st_uid==0 && facts.st_gid==0 && (facts.st_mode&07777)==0600
        && facts.st_nlink==1 && facts.st_size==0 && no_acl(op->s->files[op->index]);
}
static int leaf_chown(void* value) {
    struct leaf_operation* op=value;return fchown(op->s->files[op->index],0,10001)==0;
}
static int leaf_chmod(void* value) {
    struct leaf_operation* op=value;return fchmod(op->s->files[op->index],0640)==0;
}
static int leaf_validate_ready(void* value) {
    struct leaf_operation* op=value;struct stat facts;
    return regular(op->s->files[op->index],&facts,16384,1) && facts.st_size==0;
}
static int directory_fence(void* value) {return fence(value);}
static int directory_chown(void* value) {
    struct state* s=value;
    if(fchown(s->tls,0,10001)!=0)return 0;
    s->published=1;s->tls_facts.st_gid=10001;return 1;
}
static int directory_chmod(void* value) {
    struct state* s=value;
    if(fchmod(s->tls,0750)!=0)return 0;
    s->published=2;s->tls_facts.st_mode=(s->tls_facts.st_mode&~(mode_t)07777)|0750;return 1;
}
static int directory_validate(void* value) {
    struct state* s=value;struct stat actual;
    return directory(s->tls,&actual,1,2) && same_directory(&s->tls_facts,&actual);
}
static int directory_sync(void* value) {struct state* s=value;return fsync(s->tls)==0;}
static int parent_sync(void* value) {struct state* s=value;return fsync(s->parents[2])==0;}
static int publish(struct state* s,int index,const unsigned char* bytes,size_t count) {
    unsigned char actual[16384];struct stat before,after;int valid=0;
    if(bytes==NULL || count==0 || count>sizeof(actual) || s->files[index]>=0 || !fence(s))goto done;
    struct leaf_operation operation={s,index};
    static const hw_init_effect steps[]={leaf_create,leaf_validate_created,leaf_chown,leaf_chmod,leaf_validate_ready};
    if(!hw_init_sequence(&operation,leaf_fence,steps,sizeof(steps)/sizeof(steps[0])))goto done;
    size_t offset=0;
    while(offset<count) {
        if(!fence(s))goto done;
        ssize_t part=pwrite(s->files[index],bytes+offset,count-offset,(off_t)offset);
        if(part<0 && errno==EINTR)continue;
        if(part<=0 || (size_t)part>count-offset)goto done;
        offset+=(size_t)part;
    }
    if(!fence(s) || fsync(s->files[index])!=0 || !age(s)
            || !regular(s->files[index],&before,16384,0) || before.st_size!=(off_t)count
            || !read_exact(s,s->files[index],actual,count) || CRYPTO_memcmp(actual,bytes,count)!=0
            || !regular(s->files[index],&after,16384,0) || !same(&before,&after)
            || !digest(actual,count,s->file_digests[index]))goto done;
    s->file_facts[index]=after;s->ready[index]=1;
    if(!fence(s) || fsync(s->tls)!=0 || !fence(s))goto done;
    valid=1;
done:
    OPENSSL_cleanse(actual,sizeof(actual));return valid;
}
static int extension(X509* certificate,int nid,const char* value) {
    X509V3_CTX context;X509V3_set_ctx_nodb(&context);X509V3_set_ctx(&context,certificate,certificate,NULL,NULL,0);
    X509_EXTENSION* created=X509V3_EXT_nconf_nid(NULL,&context,nid,value);
    if(created==NULL)return 0;
    int result=X509_add_ext(certificate,created,-1);X509_EXTENSION_free(created);return result==1;
}
static int identity_create(struct state* s,int index,const char* common_name,int client) {
    EVP_PKEY_CTX* context=NULL;ASN1_INTEGER* serial=NULL;BIGNUM* number=NULL;
    unsigned char random_serial[20];int result=0;
    if(!fence(s))goto done;
    context=EVP_PKEY_CTX_new_from_name(NULL,"EC","provider=default");
    if(context==NULL || EVP_PKEY_keygen_init(context)<=0 || EVP_PKEY_CTX_set_group_name(context,"prime256v1")<=0
            || EVP_PKEY_keygen(context,&s->keys[index])<=0 || !fence(s))goto done;
    s->certificates[index]=X509_new();if(s->certificates[index]==NULL)goto done;
    X509* certificate=s->certificates[index];
    if(RAND_bytes(random_serial,sizeof(random_serial))!=1)goto done;
    random_serial[0]&=0x7f;random_serial[0]|=0x01;
    number=BN_bin2bn(random_serial,sizeof(random_serial),NULL);if(number==NULL)goto done;
    serial=BN_to_ASN1_INTEGER(number,NULL);if(serial==NULL)goto done;
    X509_NAME* subject=X509_get_subject_name(certificate);
    if(X509_set_version(certificate,2)!=1 || X509_set_serialNumber(certificate,serial)!=1
            || X509_NAME_add_entry_by_txt(subject,"CN",MBSTRING_ASC,(const unsigned char*)common_name,-1,-1,0)!=1
            || X509_set_issuer_name(certificate,subject)!=1 || X509_set_pubkey(certificate,s->keys[index])!=1
            || X509_gmtime_adj(X509_getm_notBefore(certificate),-300L)==NULL
            || X509_gmtime_adj(X509_getm_notAfter(certificate),315360000L)==NULL
            || !extension(certificate,NID_basic_constraints,"critical,CA:FALSE")
            || !extension(certificate,NID_key_usage,"critical,digitalSignature")
            || !extension(certificate,NID_ext_key_usage,client?"clientAuth":"serverAuth")
            || (!client && !extension(certificate,NID_subject_alt_name,"IP:127.0.0.1"))
            || !fence(s) || X509_sign(certificate,s->keys[index],EVP_sha256())<=0 || !fence(s)
            || X509_verify(certificate,s->keys[index])!=1 || X509_check_private_key(certificate,s->keys[index])!=1
            || X509_check_ca(certificate)!=0
            || X509_check_purpose(certificate,client?X509_PURPOSE_SSL_CLIENT:X509_PURPOSE_SSL_SERVER,0)!=1
            || X509_cmp_current_time(X509_get0_notBefore(certificate))>=0
            || X509_cmp_current_time(X509_get0_notAfter(certificate))<=0)goto done;
    result=fence(s);
done:
    OPENSSL_cleanse(random_serial,sizeof(random_serial));ASN1_INTEGER_free(serial);BN_clear_free(number);EVP_PKEY_CTX_free(context);return result;
}
static int certificate_publish(struct state* s,int identity,int file) {
    int length=i2d_X509(s->certificates[identity],NULL);unsigned char* bytes=NULL;int result=0;
    if(length<1 || length>16384 || !fence(s))goto done;
    bytes=OPENSSL_malloc((size_t)length);if(bytes==NULL)goto done;
    unsigned char* cursor=bytes;
    if(i2d_X509(s->certificates[identity],&cursor)!=length || cursor!=bytes+length)goto done;
    result=publish(s,file,bytes,(size_t)length);
done:
    if(bytes!=NULL) {
        OPENSSL_clear_free(bytes,(size_t)length);
    }
    return result;
}
static int private_publish(struct state* s) {
    int length=i2d_PrivateKey(s->keys[0],NULL);unsigned char* bytes=NULL;int result=0;
    if(length<1 || length>16384 || !fence(s))goto done;
    bytes=OPENSSL_malloc((size_t)length);if(bytes==NULL)goto done;
    unsigned char* cursor=bytes;
    if(i2d_PrivateKey(s->keys[0],&cursor)!=length || cursor!=bytes+length)goto done;
    result=publish(s,4,bytes,(size_t)length);
done:
    if(bytes!=NULL) {
        OPENSSL_clear_free(bytes,(size_t)length);
    }
    return result;
}
static int password_create(struct state* s,int index,int file) {
    unsigned char random[32],text[65];static const char hex[]="0123456789abcdef";int result=0;
    if(!fence(s) || RAND_bytes(random,sizeof(random))!=1 || !fence(s))goto done;
    for(int i=0;i<32;i++) {s->passwords[index][i*2]=hex[random[i]>>4];s->passwords[index][i*2+1]=hex[random[i]&15];}
    s->passwords[index][64]='\0';memcpy(text,s->passwords[index],64);text[64]='\n';
    if(index==1 && CRYPTO_memcmp(s->passwords[0],s->passwords[1],64)==0)goto done;
    result=publish(s,file,text,sizeof(text));
done:
    OPENSSL_cleanse(random,sizeof(random));OPENSSL_cleanse(text,sizeof(text));return result;
}
static int pkcs12_publish(struct state* s,int identity,int password,int file,const char* alias) {
    PKCS12* container=NULL;EVP_PKEY* parsed_key=NULL;X509* parsed_cert=NULL;STACK_OF(X509)* chain=NULL;
    unsigned char salt[16],*bytes=NULL;int length=0,result=0;
    if(!fence(s))goto done;
    container=PKCS12_create_ex(s->passwords[password],alias,s->keys[identity],s->certificates[identity],NULL,
        NID_aes_256_cbc,NID_aes_256_cbc,10000,10000,0,NULL,"provider=default");
    if(container==NULL || !fence(s) || RAND_bytes(salt,sizeof(salt))!=1
            || PKCS12_set_mac(container,s->passwords[password],-1,salt,sizeof(salt),10000,EVP_sha256())!=1
            || !fence(s) || PKCS12_parse(container,s->passwords[password],&parsed_key,&parsed_cert,&chain)!=1
            || parsed_key==NULL || parsed_cert==NULL || (chain!=NULL && sk_X509_num(chain)!=0)
            || EVP_PKEY_eq(parsed_key,s->keys[identity])!=1 || X509_cmp(parsed_cert,s->certificates[identity])!=0
            || !fence(s))goto done;
    length=i2d_PKCS12(container,NULL);if(length<1 || length>16384)goto done;
    bytes=OPENSSL_malloc((size_t)length);if(bytes==NULL)goto done;
    unsigned char* cursor=bytes;
    if(i2d_PKCS12(container,&cursor)!=length || cursor!=bytes+length)goto done;
    result=publish(s,file,bytes,(size_t)length);
done:
    if(bytes!=NULL)OPENSSL_clear_free(bytes,(size_t)length);
    OPENSSL_cleanse(salt,sizeof(salt));EVP_PKEY_free(parsed_key);X509_free(parsed_cert);sk_X509_pop_free(chain,X509_free);PKCS12_free(container);return result;
}
static int setup(struct state* s) {
    static const char* parts[]={"/","etc","hyperwatch-gateway"};
    for(int i=0;i<3;i++) {
        if(!age(s))return 0;
        s->parents[i]=i==0?open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)
            :openat(s->parents[i-1],parts[i],O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
        if(!directory(s->parents[i],&s->parent_facts[i],0,0))return 0;
    }
    int access=fcntl(STDIN_FILENO,F_GETFL);
    if(access<0 || (access&O_ACCMODE)==O_WRONLY || !regular(STDIN_FILENO,&s->journal_facts,4096,0))return 0;
    s->journal_size=(size_t)s->journal_facts.st_size;
    if(!read_exact(s,STDIN_FILENO,s->journal,s->journal_size) || !hw_journal_valid(s->journal,s->journal_size)
            || !digest(s->journal,s->journal_size,s->journal_digest) || !fence(s))return 0;
    struct stat existing;
    if(fstatat(s->parents[2],"tls",&existing,AT_SYMLINK_NOFOLLOW)==0 || errno!=ENOENT || !fence(s))return 0;
    if(mkdirat(s->parents[2],"tls",0700)!=0)return 0;
    if(!fence(s))return 0;
    s->tls=openat(s->parents[2],"tls",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if(!directory(s->tls,&s->tls_facts,1,0) || !exact_entries(s,0) || !fence(s)
            || fsync(s->parents[2])!=0)return 0;
    return fence(s);
}
static void clear_crypto(struct state* s) {
    for(int i=0;i<3;i++) {EVP_PKEY_free(s->keys[i]);s->keys[i]=NULL;X509_free(s->certificates[i]);s->certificates[i]=NULL;}
    OPENSSL_cleanse(s->passwords,sizeof(s->passwords));
}
static void hex_digest(const unsigned char* bytes,char output[65]) {
    static const char hex[]="0123456789abcdef";
    for(int i=0;i<32;i++) {output[i*2]=hex[bytes[i]>>4];output[i*2+1]=hex[bytes[i]&15];}output[64]='\0';
}
static int receipt(struct state* s,char output[2048]) {
    char hashes[8][65],journal[65];for(int i=0;i<8;i++)hex_digest(s->file_digests[i],hashes[i]);hex_digest(s->journal_digest,journal);
    int size=snprintf(output,2048,"{\"files\":{\"client-password\":\"%s\",\"guacd-client.der\":\"%s\",\"guacd-client.p12\":\"%s\",\"guacd-server.der\":\"%s\",\"guacd-server.key\":\"%s\",\"web-password\":\"%s\",\"web-server.der\":\"%s\",\"web-server.p12\":\"%s\"},\"formatVersion\":1,\"journalSha256\":\"%s\",\"packageVersion\":\"1.3.7\",\"schemaVersion\":9,\"state\":\"tls-initialized-unverified\"}\n",
        hashes[0],hashes[1],hashes[2],hashes[3],hashes[4],hashes[5],hashes[6],hashes[7],journal);
    return size>0 && size<2048?size:0;
}
int main(int argc,char** argv) {
    (void)argv;
    if(argc!=1 || getuid()!=0 || geteuid()!=0 || getgid()!=0 || getegid()!=0)return 2;
    for(char** item=environ;item!=NULL && *item!=NULL;item++)
        if(!strncmp(*item,"OPENSSL_",8) || !strncmp(*item,"LD_",3))return 2;
    struct state s;memset(&s,0,sizeof(s));for(int i=0;i<3;i++)s.parents[i]=-1;
    for(int i=0;i<8;i++)s.files[i]=-1;
    s.tls=-1;s.accepted=s.observed=millis();
    int valid=0;char output[2048];memset(output,0,sizeof(output));umask(0077);
    if(!age(&s) || OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG,NULL)!=1)goto done;
    s.provider=OSSL_PROVIDER_load(NULL,"default");
    if(s.provider==NULL || EVP_set_default_properties(NULL,"provider=default")!=1 || !setup(&s))goto done;
    if(!identity_create(&s,0,"HyperWatch-guacd-server",0) || !identity_create(&s,1,"HyperWatch-guacd-client",1)
            || !identity_create(&s,2,"HyperWatch-web-server",0) || !fence(&s))goto done;
    for(int a=0;a<3;a++)for(int b=a+1;b<3;b++)if(EVP_PKEY_eq(s.keys[a],s.keys[b])!=0)goto done;
    if(!certificate_publish(&s,0,3) || !private_publish(&s) || !certificate_publish(&s,1,1)
            || !certificate_publish(&s,2,6) || !password_create(&s,0,0) || !password_create(&s,1,5)
            || !pkcs12_publish(&s,1,0,2,"guacd-client") || !pkcs12_publish(&s,2,1,7,"web-server")
            || !exact_entries(&s,1) || !fence(&s))goto done;
    static const hw_init_effect publication[]={directory_chown,directory_chmod,directory_validate,directory_sync,parent_sync};
    if(!hw_init_sequence(&s,directory_fence,publication,sizeof(publication)/sizeof(publication[0])))goto done;
    valid=receipt(&s,output);
done:
    clear_crypto(&s);
    for(int i=7;i>=0;i--)if(!retire(&s,&s.files[i]))valid=0;
    if(!retire(&s,&s.tls))valid=0;
    for(int i=2;i>=0;i--)if(!retire(&s,&s.parents[i]))valid=0;
    if(s.provider!=NULL && OSSL_PROVIDER_unload(s.provider)!=1)valid=0;
    OPENSSL_cleanse(s.journal,sizeof(s.journal));
    if(!valid || !age(&s)) {OPENSSL_cleanse(output,sizeof(output));return 2;}
    int flags=fcntl(STDOUT_FILENO,F_GETFL);
    if(flags<0 || fcntl(STDOUT_FILENO,F_SETFL,flags|O_NONBLOCK)!=0)return 2;
    size_t sent=0;
    while(sent<(size_t)valid) {
        if(!age(&s))return 2;
        ssize_t part=write(STDOUT_FILENO,output+sent,(size_t)valid-sent);
        if(part<0 && errno==EINTR)continue;
        if(part<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) {
            struct pollfd pending={STDOUT_FILENO,POLLOUT,0};if(poll(&pending,1,10)<0 && errno!=EINTR)return 2;continue;
        }
        if(part<=0)return 2;
        sent+=(size_t)part;
    }
    OPENSSL_cleanse(output,sizeof(output));return age(&s)?0:2;
}
