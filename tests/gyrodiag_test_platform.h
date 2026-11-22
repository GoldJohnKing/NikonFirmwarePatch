/* Host-only fault injection for the actual firmware queue and writer code. */
#include <assert.h>
#include <string.h>

static u8 test_window[0x2000] __attribute__((aligned(64)));
static u8 test_context[0x150];
static u8 test_reply[0x98];
static u32 test_bodyvr_type=3;
static u8 test_bodyvr_status=1;
#undef STATE_VA
#define STATE_VA ((u64)test_window)
static int test_service, test_mounted, test_fs_calls, test_create_calls;
static int test_short_write, test_close_error, test_create_error;
static int test_lookup_error;
static u32 test_file_size[100];
static u8 test_files[100][16384];
static int test_fd=-1;

static u64 test_counter(void) { return 24000000; }
static u32 test_load32(u64 address) {
    if(address==0xA03B93664ul) return test_bodyvr_type;
    if(address>=(u64)test_context && address+4<=(u64)test_context+sizeof(test_context)) {
        u32 value;
        memcpy(&value,(const void *)address,sizeof(value));
        return value;
    }
    if(address==0xA02E81610ul) return test_service?93:0;
    if(address==0xA02E81648ul) return test_service?187:0;
    if(address==0xA049C5218ul) return test_mounted?1:0;
    return 0;
}
static u8 test_load8(u64 address) {
    if(address==0xA03B9366Cul) return test_bodyvr_status;
    if(address>=(u64)test_context && address<(u64)test_context+sizeof(test_context))
        return *(const u8 *)address;
    if(address==0xA049C52A0ul) return test_mounted?1:0;
    if(address==0xA049C5260ul) return 'A';
    if(address==0xA049C5261ul) return ':';
    return 0;
}
static u64 test_load64(u64 address) {
    if(address==0xA02E81638ul) return test_service?0xA02E81610ul:0;
    if(address==0xA02E81658ul) return test_service?0x402d9a64ul:0;
    return 0;
}
static int test_index(const char *name) {
    assert(strlen(name)==14);
    assert(name[0]=='A' || name[0]=='B');
    assert(name[8]>='0' && name[8]<='9' && name[9]>='0' && name[9]<='9');
    return (name[8]-'0')*10+name[9]-'0';
}
static int test_exists(const char *name) {
    ++test_fs_calls;
    assert(test_service);
    if(name[0]=='B') return (int)0x80000001u;
    if(test_lookup_error) return test_lookup_error;
    return test_file_size[test_index(name)]?0:(int)0x80000010u;
}
static int test_create(const char *name,u32 flags) {
    ++test_fs_calls; ++test_create_calls;
    assert(test_service && flags==0x20 && name[0]=='A');
    int index=test_index(name);
    assert(!test_file_size[index]); /* A duplicate create would truncate data. */
    if(test_create_error) return -1;
    test_fd=index;
    return index;
}
static int test_write(int fd,u64 data,u32 size,u32 *written) {
    ++test_fs_calls;
    assert(test_service && fd==test_fd && test_file_size[fd]+size<=sizeof(test_files[fd]));
    *written=test_short_write==2?size/2:(test_short_write?0:size);
    memcpy(test_files[fd]+test_file_size[fd],(const void *)data,*written);
    test_file_size[fd]+=*written;
    return 0;
}
static int test_close(int fd) {
    ++test_fs_calls;
    assert(fd==test_fd);
    test_fd=-1;
    return test_close_error?-1:0;
}
static void test_create_task(void *task,void (*callback)(u32),u32 mask,void *spec) {
    (void)callback; (void)spec;
    assert(mask==2);
    *(int *)task=44;
    *(int *)((u8 *)task+0x38)=73;
}
static const u8 *test_task_spec(u32 id) {
    static const u32 spec[7]={2,28,8192,0,0,0,0};
    assert(id==0x6c);
    return (const u8 *)spec;
}
#define LOAD8(a) test_load8(a)
#define LOAD32(a) test_load32(a)
#define LOAD64(a) test_load64(a)
#define EXISTS test_exists
#define CREATE test_create
#define WRITE test_write
#define CLOSE test_close
#define CLEAN(p,n) ((void)(p),(void)(n))
#define FILE_TASK_DESC test_task_spec
#define CREATE_TASK test_create_task
#define RUN_TASK(p) ((void)(p))
#define SIGNAL_TASK(p,n) ((void)(p),(void)(n))
#define WAIT_EVENT(p,n,o,t) ((void)(p),(void)(n),(void)(o),(void)(t),0)
#define ORIGINAL_T3(p) ((void)(p))
#define ORIGINAL_INIT(p) ((void)(p),1ul)
#define ORIGINAL_REQUEST(t,p,c) ((void)(t),(void)(p),(void)(c),0u)
#define ORIGINAL_MOVIE_OPEN(p,f,m) ((void)(p),(void)(f),(void)(m),0l)
