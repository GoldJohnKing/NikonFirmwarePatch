/* Standalone Z8 C3.11 Body VR type-3 experiment. No calibrated gyro claim.
 * The hooks replace stock request, response-dispatch, sample, init and movie
 * recording-side file-open trampoline. This unit is never combined with the
 * released feature recipes. All mutable state is in the boot-copied data
 * mirror; the code cave contains only text and read-only constants. */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long s64;

#define STATE_VA 0xA02816000ul
#define READY 0x31445947u                 /* GYD1 */
#define SLOTS 25u
#define PROBE_SLOTS 3u
#define PROBE_ATTEMPTS 3u
#define RECORD_BYTES 0xE0u
#define SLOT_BYTES 0x100u                /* one 64-byte cache-line set per slot */
#define PAYLOAD_BYTES 0x98u
#define FORMAT_VERSION 2u
#define KIND_SAMPLE 1u
#define KIND_OPEN 2u
#define KIND_CLOSE 3u
#define KIND_BOOT 5u
#define KIND_REQUEST 6u
#define KIND_PROBE 7u
#define KIND_STATUS 8u
#define KIND_CALLBACK 9u
#define KIND_REQUEST_TRACE 10u
#define KIND_DISPATCH 11u
#define WRITER_EVENT 2u                 /* stock Body VR worker waits on event bit 1 */
#define SAMPLE_STATUS_INTERVAL 32u
#define SAMPLE_AUX_ACTIVE 0x80000000u
#define REQUEST_TRACE_INTERVAL 128u
#define DISPATCH_RECORD_LIMIT 16u
#ifndef BODYVR_REPLY_ADDRESS
#define BODYVR_REPLY_ADDRESS 0xA03B8B040ul
#endif
#ifdef GYRODIAG_HOST_TEST
#include "gyrodiag_test_platform.h"
#else
#define ORIGINAL_T3 ((void (*)(const void *))0x40ebd14cul)
#define ORIGINAL_INIT ((u64 (*)(void *))0x41150468ul)
#define ORIGINAL_REQUEST ((u32 (*)(u32,void *,void *))0x40ebf170ul)
#define ORIGINAL_MOVIE_OPEN ((s64 (*)(const void *,const void *,u32))0x40ca1a4cul)
#define FILE_TASK_DESC ((const u8 *(*)(u32))0x40c011fcul)
#define CREATE_TASK ((void (*)(void *,void (*)(u32),u32,void *))0x40c0020cul)
#define RUN_TASK ((void (*)(void *))0x40c00298ul)
#define SIGNAL_TASK ((void (*)(void *,u32))0x40c002a0ul)
#define WAIT_EVENT ((int (*)(void *,u32,u32 *,u32))0x40d2bdacul)
#define EXISTS ((int (*)(const char *))0x402db1acul)
#define CREATE ((int (*)(const char *,u32))0x402dad04ul)
#define WRITE ((int (*)(int,u64,u32,u32 *))0x402dabb8ul)
#define CLOSE ((int (*)(int))0x402daaacul)
#define CLEAN ((void (*)(const void *,u32))0x40d2b8b8ul)
#define LOAD8(a) (*(volatile const u8 *)(u64)(a))
#define LOAD32(a) (*(volatile const u32 *)(u64)(a))
#define LOAD64(a) (*(volatile const u64 *)(u64)(a))
#endif
#define FILE_SERVICE 0xA02E81610ul
#define FILE_MISSING ((int)0x80000010u)
/* Boot-time enable of the stock VrDb gyro recording, Task 3.5 candidate 2
 * (tools/gyrodiag-vrdb-debug/breakpoint/conclusions.md, section (c)) with
 * the Ruling 11 ordering: copy first, flip last.
 * VRDB_SETADS_FLAGS8 is the bank-8 entry of the stock flag table at
 * 0xA03424B48 with 0x58-byte rows; its bit 6 routes the stock SETADS
 * getter FUN_40d713d4 from the bank-8 flash base VRDB_BANK8_BASE to the
 * RAM mirror table at 0xA034523F0. VRDB_SETADS_ID 0x413 is the VrDb mode
 * byte the movie-side consumers read. The copy refreshes the whole mirror
 * from the persisted bank 8 first, so after the flip the other ids routed
 * through the same flag keep reading their persisted values; only 0x413
 * changes. VRDB_COPY_BYTES matches the official refresh semantics: the
 * ROM-default copy FUN_40d714f0 copies 0x1FFFC bytes and the write-back
 * refresh FUN_40d6f204 copies *(row+0x18)-4 = 0x20000-4 for bank 8; the
 * last 4 bytes are the tail word, left to the stock services. All three
 * addresses are plain stock DRAM or the read-only flash mapping, outside
 * this unit's code cave and data mirror window. The stock setter
 * FUN_40d7144C writes the same mirror slot but then submits the bank-8
 * flash write-back through FUN_40d6d048(0x4380011,8); this unit writes
 * everything directly, so no flash programming and no service command
 * ever happen. */
#define VRDB_SETADS_FLAGS8 0xA03424E08ul
#define VRDB_SETADS_MIRROR 0xA034523F0ul
#define VRDB_SETADS_ID 0x413u
#define VRDB_MODE 4u
#define VRDB_BANK8_BASE 0x45A40000ul
#define VRDB_COPY_BYTES 0x1FFFCu

typedef struct {
    u8 task[0x60];                       /* stock task object uses +0x00..+0x53 */
    u8 descriptor[0x60];                 /* private mutable 0x1c-byte task spec + name */
    u8 reserved0[0x40];
    volatile u32 producer_lock;
    volatile u32 head;
    volatile u32 tail;
    volatile u32 sequence;
    volatile u32 dropped;
    volatile u32 active;
    volatile u32 disabled;
    volatile u32 io_error;
    volatile u32 ready;
    volatile u32 next_file;
    volatile u32 close_pending;
    volatile int file_fd;
    volatile u32 request_probe;
    volatile u32 sample_probe;
    volatile u32 signal_returns;
    volatile u32 writer_calls;
    volatile u32 writer_last_events;
    volatile u32 writer_bad_mask;
    volatile u32 writer_not_ready;
    volatile int last_exists_a;
    volatile int last_exists_b;
    volatile int last_create_a;
    volatile int last_create_b;
    volatile u32 open_attempts;
    volatile int last_write_rc;
    volatile u32 last_written;
    volatile u32 last_write_size;
    volatile int last_close_rc;
    volatile u32 probe_pending;
    volatile u32 probe_written;
    volatile u32 probe_failed;
    volatile u32 service_deferred;
    volatile u32 service_started;
    volatile u32 writer_entered;
    u32 probe_attempts[PROBE_SLOTS];
    volatile u32 ready_drives;
    volatile u32 card_deferred;
    volatile u32 movie_calls;
    volatile u32 movie_mode1_calls;
    volatile u32 movie_end_calls;
    volatile u32 last_movie_mode;
    volatile u32 sample_count;
    volatile u32 status_count;
    volatile u32 last_sample_active;
    volatile u32 request_count;
    volatile u32 dispatch_count;
    volatile u32 callback_count;
    volatile u32 pointer_mismatch_count;
    volatile u32 dispatch_record_attempts;
    volatile u32 callback_probe;
    volatile u64 last_dispatch_signature;
    u8 reserved1[0x100-54*4];
    u8 ring[SLOTS][SLOT_BYTES];
    u8 probes[PROBE_SLOTS][SLOT_BYTES];
    u8 reserved2[0x1ff];
    u8 boot_magic;
} State;

_Static_assert(sizeof(State)==0x2000, "diagnostic window size");
_Static_assert(__builtin_offsetof(State, ring)==0x200, "diagnostic queue position");
static State *const state=(State *)STATE_VA;

static const u8 header[64] = {
    'Z','8','G','Y','D','I','A','G', FORMAT_VERSION,0,64,0,224,0,0,0,
    0x2b,0x43,0xa3,0x1c,0x9d,0xe8,0x38,0xf8,
    0x4b,0x12,0x41,0x6d,0xe4,0x34,0x8a,0x70,
    0x04,0xe6,0x5b,0xe0,0x7f,0x85,0x3e,0xc5,
    0x6e,0xc2,0xb1,0x0f,0x3a,0x8e,0x38,0x53,
    'B','O','D','Y','V','R','-','T','3','-','D','B','G','4',0,0
};

static void copy(u8 *dst,const u8 *src,u32 size) {
    while(size--) *dst++=*src++;
}
static void zero(u8 *dst,u32 size) {
    while(size--) *dst++=0;
}
static void put16(u8 *dst,u16 value) {
    dst[0]=(u8)value; dst[1]=(u8)(value>>8);
}
static void put32(u8 *dst,u32 value) {
    for(u32 i=0;i<4;i++) { dst[i]=(u8)value; value>>=8; }
}
static void put64(u8 *dst,u64 value) {
    for(u32 i=0;i<8;i++) { dst[i]=(u8)value; value>>=8; }
}
static u64 cntpct(void) {
#ifdef GYRODIAG_HOST_TEST
    return test_counter();
#else
    u64 value;
    __asm__ volatile("isb; mrs %0, cntpct_el0" : "=r"(value) :: "memory");
    return value;
#endif
}
static u64 cntfrq(void) {
#ifdef GYRODIAG_HOST_TEST
    return 24000000;
#else
    u64 value;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(value));
    return value;
#endif
}

/* This is a service-start gate, not proof that a card is mounted. The stock
 * start at 0x402da7ec passes this object to 0x40c00298; the latter stores
 * that same pointer at +0x28 before starting its event loop. */
static int file_service_started(void) {
    return (int)LOAD32(FILE_SERVICE)>0 && (int)LOAD32(FILE_SERVICE+0x38)>0 &&
           LOAD64(FILE_SERVICE+0x28)==FILE_SERVICE &&
           LOAD64(FILE_SERVICE+0x48)==0x402d9a64ul;
}

/* 0x408bd994 rejects a volume unless the filesystem is initialized and its
 * status byte is 1. 0x408bd9f4 identifies the two slots by their volume name,
 * so do not assume slot zero is always A:. Only read these stock fields. */
static u32 mounted_drives(void) {
    if(!LOAD32(0xA049C5218ul)) return 0;
    u32 mask=0;
    for(u32 i=0;i<2;i++) {
        u64 volume=0xA049C5250ul+(u64)i*0xc0;
        if(LOAD8(volume+0x50)!=1 || LOAD8(volume+0x11)!=':' ||
           LOAD8(volume+0x12)!=0) continue;
        u8 drive=LOAD8(volume+0x10);
        if(drive=='A') mask|=1;
        if(drive=='B') mask|=2;
    }
    return mask;
}

/* The producer never waits for the other producer or the card. The event
 * hook and the Body VR callback can race, so a contended enqueue is counted
 * as a drop. The consumer sees only fully published records. */
static int enqueue_full(u32 kind,const u8 *reply,u32 aux,u32 status,
                        u32 trace_count,u32 trace_value) {
    State *s=state;
    if(__atomic_load_n(&s->ready,__ATOMIC_ACQUIRE)!=READY ||
       (__atomic_load_n(&s->disabled,__ATOMIC_RELAXED) &&
        kind!=KIND_BOOT && kind!=KIND_REQUEST && kind!=KIND_PROBE)) return 0;
    u32 seq=__atomic_fetch_add(&s->sequence,1,__ATOMIC_RELAXED);
    if(__atomic_exchange_n(&s->producer_lock,1,__ATOMIC_ACQUIRE)) {
        __atomic_fetch_add(&s->dropped,1,__ATOMIC_RELAXED);
        return 0;
    }
    u32 head=__atomic_load_n(&s->head,__ATOMIC_RELAXED);
    u32 tail=__atomic_load_n(&s->tail,__ATOMIC_ACQUIRE);
    if(head-tail>=SLOTS) {
        __atomic_fetch_add(&s->dropped,1,__ATOMIC_RELAXED);
        __atomic_store_n(&s->disabled,1,__ATOMIC_RELEASE);
        __atomic_store_n(&s->close_pending,1,__ATOMIC_RELEASE);
        __atomic_store_n(&s->producer_lock,0,__ATOMIC_RELEASE);
        SIGNAL_TASK(s->task,WRITER_EVENT);
        return 0;
    }
    u8 *record=s->ring[head%SLOTS];
    zero(record,RECORD_BYTES);
    copy(record,(const u8 *)"Z8GR",4);
    put16(record+4,FORMAT_VERSION);
    put16(record+6,(u16)kind);
    put32(record+8,seq);
    u32 has_slot_time=(kind==KIND_SAMPLE || kind==KIND_PROBE || kind==KIND_REQUEST ||
                       kind==KIND_CALLBACK || kind==KIND_REQUEST_TRACE ||
                       kind==KIND_DISPATCH);
    put32(record+12,has_slot_time?
          (LOAD32(0xA03B92A38ul)&7):0xffffffffu);
    put32(record+16,status);
    put32(record+20,__atomic_load_n(&s->dropped,__ATOMIC_RELAXED));
    if(has_slot_time) {
        u32 slot=LOAD32(0xA03B92A38ul)&7;
        put64(record+24,LOAD64(0xA03B92810ul+(u64)slot*8));
    }
    if((kind==KIND_SAMPLE || kind==KIND_PROBE) && reply) {
        copy(record+64,reply,PAYLOAD_BYTES);
        put32(record+48,PAYLOAD_BYTES);
    }
    put64(record+32,cntpct());
    put64(record+40,cntfrq());
    put32(record+52,aux);
    put32(record+56,trace_count);
    put32(record+60,trace_value);
    __atomic_store_n(&s->head,head+1,__ATOMIC_RELEASE);
    __atomic_store_n(&s->producer_lock,0,__ATOMIC_RELEASE);
    SIGNAL_TASK(s->task,WRITER_EVENT);
    __atomic_fetch_add(&s->signal_returns,1,__ATOMIC_RELAXED);
    return 1;
}

__attribute__((noinline,used)) static int enqueue(u32 kind,const u8 *reply,u32 aux,u32 status) {
    return enqueue_full(kind,reply,aux,status,0,0);
}

static int write_all(int fd,const u8 *data,u32 size) {
    u32 written=0;
    CLEAN(data,size);
    int rc=WRITE(fd,(u64)data,size,&written);
    state->last_write_rc=rc;
    state->last_written=written;
    state->last_write_size=size;
    return rc==0 && written==size;
}

/* Only the dedicated task calls filesystem APIs. Each take gets a new file;
 * an existing diagnostic file is never overwritten. */
static int open_log(State *s) {
    char name[16]="A:\\Z8GYR00.BIN";
    u8 local_header[64] __attribute__((aligned(64)));
    for(u32 i=s->next_file;i<100;i++) {
        ++s->open_attempts;
        u32 existing=0;
        u32 failed=0;
        name[8]=(char)('0'+i/10);
        name[9]=(char)('0'+i%10);
        for(u32 drive=0;drive<2;drive++) {
            if(!(s->ready_drives&(1u<<drive))) continue;
            name[0]=drive?'B':'A';
            int exists=EXISTS(name);
            if(drive) s->last_exists_b=exists;
            else s->last_exists_a=exists;
            if(exists>=0) { existing=1; continue; }
            /* Other negative values can mean no card or an I/O error. */
            if(exists!=FILE_MISSING) { failed=1; continue; }
            int fd=CREATE(name,0x20);
            if(drive) s->last_create_b=fd;
            else s->last_create_a=fd;
            if(fd<0) { failed=1; continue; }
            s->next_file=i+1;
            copy(local_header,header,sizeof(header));
            if(!write_all(fd,local_header,sizeof(local_header))) {
                s->last_close_rc=CLOSE(fd);
                return -1;
            }
            return fd;
        }
        if(failed && !existing) return -1;
    }
    return -1;
}

static void fail_io(State *s) {
    __atomic_fetch_add(&s->io_error,1,__ATOMIC_RELAXED);
    __atomic_store_n(&s->disabled,1,__ATOMIC_RELEASE);
    if(s->file_fd>=0) { CLOSE(s->file_fd); s->file_fd=-1; }
}

/* Closed one-record files test the task and card independently of movie mode.
 * A failed early boot probe must not disable a later, valid recording. */
static int write_probe(State *s,const u8 *record) {
    if(s->file_fd>=0) {
        int ok=write_all(s->file_fd,record,RECORD_BYTES);
        if(!ok) fail_io(s);
        return ok;
    }
    int fd=open_log(s);
    if(fd<0) return 0;
    int ok=write_all(fd,record,RECORD_BYTES);
    s->last_close_rc=CLOSE(fd);
    return ok && s->last_close_rc==0;
}

static void write_pending_probes(State *s) {
    if(!s->ready_drives || !file_service_started()) return;
    for(u32 i=0;i<PROBE_SLOTS;i++) {
        u32 bit=1u<<i;
        if(!(s->probe_pending&bit)) continue;
        ++s->probe_attempts[i];
        if(write_probe(s,s->probes[i])) {
            s->probe_written|=bit;
            s->probe_pending&=~bit;
        } else {
            __atomic_fetch_add(&s->io_error,1,__ATOMIC_RELAXED);
            if(s->probe_attempts[i]>=PROBE_ATTEMPTS) {
                s->probe_failed|=bit;
                s->probe_pending&=~bit;
            }
        }
    }
}

static void writer_once(u32 events) {
    State *s=state;
    __atomic_fetch_add(&s->writer_calls,1,__ATOMIC_RELAXED);
    __atomic_store_n(&s->writer_last_events,events,__ATOMIC_RELAXED);
    if(events && !(events&WRITER_EVENT)) {
        __atomic_fetch_add(&s->writer_bad_mask,1,__ATOMIC_RELAXED);
        return;
    }
    if(__atomic_load_n(&s->ready,__ATOMIC_ACQUIRE)!=READY) {
        __atomic_fetch_add(&s->writer_not_ready,1,__ATOMIC_RELAXED);
        return;
    }
    int service=file_service_started();
    if(service) s->service_started=1;
    s->ready_drives=service?mounted_drives():0;
    int io_ready=service && s->ready_drives;
    while(1) {
        u32 tail=__atomic_load_n(&s->tail,__ATOMIC_RELAXED);
        u32 head=__atomic_load_n(&s->head,__ATOMIC_ACQUIRE);
        if(tail==head) break;
        const u8 *record=s->ring[tail%SLOTS];
        u32 kind=(u32)record[6]|(u32)record[7]<<8;
        if(kind==KIND_BOOT || kind==KIND_REQUEST || kind==KIND_PROBE) {
            u32 index=kind-KIND_BOOT;
            u32 bit=1u<<index;
            if(!((s->probe_pending|s->probe_written|s->probe_failed)&bit)) {
                copy(s->probes[index],record,RECORD_BYTES);
                s->probe_pending|=bit;
            } else {
                __atomic_fetch_add(&s->dropped,1,__ATOMIC_RELAXED);
            }
            __atomic_store_n(&s->tail,tail+1,__ATOMIC_RELEASE);
            continue;
        }
        /* Keep data records queued until the service and a volume are ready.
         * A response can arrive during boot, before the card task has opened
         * its volume. Consuming it here would lose the only copy. */
        if(!io_ready) break;
        write_pending_probes(s);
        if(!s->disabled && kind==KIND_OPEN) {
            int fd=s->file_fd;
            s->file_fd=-1;
            if(fd>=0 && CLOSE(fd)!=0) fail_io(s);
            if(!s->disabled) {
                s->file_fd=open_log(s);
                if(s->file_fd<0) fail_io(s);
            }
        }
        /* A movie boundary is optional in h7. If the recording-side hook is
         * not reached, the first sample or status record starts the stream. */
        if(!s->disabled && s->file_fd<0 &&
           (kind==KIND_SAMPLE || kind==KIND_STATUS || kind==KIND_CALLBACK ||
            kind==KIND_REQUEST_TRACE || kind==KIND_DISPATCH)) {
            s->file_fd=open_log(s);
            if(s->file_fd<0) fail_io(s);
        }
        if(!s->disabled && s->file_fd>=0 && !write_all(s->file_fd,record,RECORD_BYTES)) fail_io(s);
        if(kind==KIND_CLOSE) {
            int fd=s->file_fd;
            s->file_fd=-1;
            if(fd>=0 && CLOSE(fd)!=0) fail_io(s);
            __atomic_store_n(&s->close_pending,0,__ATOMIC_RELEASE);
        }
        __atomic_store_n(&s->tail,tail+1,__ATOMIC_RELEASE);
    }
    if(__atomic_load_n(&s->close_pending,__ATOMIC_ACQUIRE)) {
        int fd=s->file_fd;
        s->file_fd=-1;
        if(fd>=0 && CLOSE(fd)!=0) fail_io(s);
        __atomic_store_n(&s->close_pending,0,__ATOMIC_RELEASE);
    }
    if(s->probe_pending && !service) ++s->service_deferred;
    if(s->probe_pending && service && !s->ready_drives) ++s->card_deferred;
    if(io_ready) write_pending_probes(s);
}

/* The stock callback wrapper invokes this once after the first enqueue.
 * Timed waits retry only pending probes; sample events wake it immediately.
 * No filesystem call runs until the stock service task has been started. */
static void writer(u32 events) {
    State *s=state;
    ++s->writer_entered;
    for(;;) {
        writer_once(events);
        events=0;
        u32 pending=__atomic_load_n(&s->head,__ATOMIC_ACQUIRE)!=
                    __atomic_load_n(&s->tail,__ATOMIC_RELAXED);
        WAIT_EVENT(s->task+0x38,WRITER_EVENT,&events,
                   (s->probe_pending || pending || s->close_pending)?250u:0xffffffffu);
    }
}

static void init_state(void) {
    State *s=state;
    if(s->boot_magic!=0xa5 || s->ready==READY) return;
    const u8 *spec=FILE_TASK_DESC(0x6c); /* stock filesystem service task */
    if(!spec || *(const u32 *)spec>3 || *(const u32 *)(spec+8)<0x800) return;
    zero((u8 *)s,0x1fff);           /* preserve the boot-copy witness byte */
    s->last_exists_a=s->last_exists_b=-999;
    s->last_create_a=s->last_create_b=-999;
    s->last_write_rc=s->last_close_rc=-999;
    copy(s->descriptor,spec,0x1c);  /* stock class, priority, stack and affinity */
    /* CREATE_TASK reads the task and event name at descriptor+0x0d. */
    copy(s->descriptor+0x0d,(const u8 *)"GyrDiag",8);
    s->file_fd=-1;
    CREATE_TASK(s->task,writer,WRITER_EVENT,s->descriptor);
    if(*(volatile const int *)s->task<=0 ||
       *(volatile const int *)(s->task+0x38)<=0) return;
    /* 0x40c0020c only registers the task. The stock wrapper at 0x40c00298
     * passes the task object as its thread argument and starts scheduling. */
    RUN_TASK(s->task);
    __atomic_store_n(&s->ready,READY,__ATOMIC_RELEASE);
    enqueue(KIND_BOOT,0,0,0);
}

/* Keep the first request and a sparse trace while counting every submission. */
__attribute__((used)) u32 gyro_request_hook(u32 type,void *context,void *callback) {
    u32 result=ORIGINAL_REQUEST(type,context,callback);
    if(type==3) {
        u32 count=__atomic_add_fetch(&state->request_count,1,__ATOMIC_RELAXED);
        if(!__atomic_load_n(&state->request_probe,__ATOMIC_ACQUIRE)) {
            if(enqueue_full(KIND_REQUEST,0,result,type,count,(u32)(u64)callback))
                __atomic_store_n(&state->request_probe,1,__ATOMIC_RELEASE);
        } else if(count%REQUEST_TRACE_INTERVAL==0) {
            enqueue_full(KIND_REQUEST_TRACE,0,result,type,count,(u32)(u64)callback);
        }
    }
    return result;
}

/* 0x40EC06A4 branches here before the stock status and type checks. x19 and
 * x20 still hold the callback context and response object at this point. */
__attribute__((used)) void gyro_dispatch_stage_hook(const void *context,
                                                     const void *response) {
    u32 type=LOAD32((u64)context+0x144);
    u32 result=LOAD8((u64)context+0x14c);
    u32 status=result|(type<<8);
    u32 count=__atomic_add_fetch(&state->dispatch_count,1,__ATOMIC_RELAXED);
    u32 pointer=(u32)(u64)response;
    u64 signature=((u64)pointer<<32)|status;
    u64 previous=__atomic_exchange_n(&state->last_dispatch_signature,signature,
                                     __ATOMIC_RELAXED);
    if((count==1 || previous!=signature) &&
       __atomic_load_n(&state->dispatch_record_attempts,__ATOMIC_RELAXED)<
           DISPATCH_RECORD_LIMIT) {
        u32 attempt=__atomic_fetch_add(&state->dispatch_record_attempts,1,
                                       __ATOMIC_RELAXED);
        if(attempt<DISPATCH_RECORD_LIMIT)
            enqueue_full(KIND_DISPATCH,0,pointer,status,count,pointer);
    }
}

/* This replaces the status-byte load at 0x40EC06A4, records the callback,
 * replays that load, then rejoins the stock dispatcher after the instruction. */
#ifdef GYRODIAG_HOST_TEST
__attribute__((used)) void gyro_dispatch_trampoline(void) { }
#else
__attribute__((used,section(".text.entry"),naked)) void gyro_dispatch_trampoline(void) {
    __asm__ volatile(
        "stp x0, x1, [sp, #-16]!\n"
        "stp x2, x3, [sp, #-16]!\n"
        "stp x4, x5, [sp, #-16]!\n"
        "stp x6, x7, [sp, #-16]!\n"
        "stp x8, x9, [sp, #-16]!\n"
        "stp x10, x11, [sp, #-16]!\n"
        "stp x12, x13, [sp, #-16]!\n"
        "stp x14, x15, [sp, #-16]!\n"
        "stp x16, x17, [sp, #-16]!\n"
        "stp x18, x30, [sp, #-16]!\n"
        "mrs x16, nzcv\n"
        "str x16, [sp, #-16]!\n"
        "mov x0, x19\n"
        "mov x1, x20\n"
        "bl gyro_dispatch_stage_hook\n"
        "ldr x16, [sp], #16\n"
        "msr nzcv, x16\n"
        "ldp x18, x30, [sp], #16\n"
        "ldp x16, x17, [sp], #16\n"
        "ldp x14, x15, [sp], #16\n"
        "ldp x12, x13, [sp], #16\n"
        "ldp x10, x11, [sp], #16\n"
        "ldp x8, x9, [sp], #16\n"
        "ldp x6, x7, [sp], #16\n"
        "ldp x4, x5, [sp], #16\n"
        "ldp x2, x3, [sp], #16\n"
        "ldp x0, x1, [sp], #16\n"
        "ldrb w8, [x19, #0x14c]\n"
        ".global gyro_dispatch_resume\n"
        "gyro_dispatch_resume:\n"
        ".inst 0xd503201f\n");
}
#endif

/* The call at 0x40EC06E0 is reached for a successful type-3 response. Capture
 * before the stock history update. The dispatcher hook records earlier stages. */
__attribute__((used,section(".text.entry"))) void gyro_sample_hook(const void *reply) {
    u32 type=LOAD32(0xA03B93664ul);
    u32 result=LOAD8(0xA03B9366Cul);
    u32 status=result|(type<<8);
    u32 count=__atomic_add_fetch(&state->callback_count,1,__ATOMIC_RELAXED);
    u32 pointer=(u32)(u64)reply;
    if(result && type==3) {
        const u8 *payload=(u64)reply==BODYVR_REPLY_ADDRESS?(const u8 *)reply:0;
        if(!__atomic_load_n(&state->sample_probe,__ATOMIC_ACQUIRE) &&
           enqueue_full(KIND_PROBE,payload,pointer,status,count,pointer))
            __atomic_store_n(&state->sample_probe,1,__ATOMIC_RELEASE);
        if(payload) {
            u32 active=__atomic_load_n(&state->active,__ATOMIC_ACQUIRE);
            u32 movie_calls=__atomic_load_n(&state->movie_calls,__ATOMIC_RELAXED);
            u32 sample_no=__atomic_fetch_add(&state->sample_count,1,__ATOMIC_RELAXED)+1;
            u32 aux=(movie_calls&~SAMPLE_AUX_ACTIVE)|
                    (active?SAMPLE_AUX_ACTIVE:0);
            __atomic_store_n(&state->last_sample_active,active,__ATOMIC_RELAXED);
            enqueue_full(KIND_SAMPLE,payload,aux,status,count,pointer);
            if(sample_no%SAMPLE_STATUS_INTERVAL==0) {
                u32 marker=(active?1u:0u)|
                           ((__atomic_load_n(&state->last_movie_mode,
                                             __ATOMIC_RELAXED)&0xffu)<<8);
                if(enqueue_full(KIND_STATUS,0,movie_calls,marker,
                                __atomic_load_n(&state->dispatch_count,
                                                __ATOMIC_RELAXED),
                                __atomic_load_n(&state->callback_count,
                                                __ATOMIC_RELAXED)))
                    __atomic_fetch_add(&state->status_count,1,__ATOMIC_RELAXED);
            }
        } else {
            __atomic_fetch_add(&state->pointer_mismatch_count,1,__ATOMIC_RELAXED);
            if(!__atomic_exchange_n(&state->callback_probe,1,__ATOMIC_ACQ_REL))
                enqueue_full(KIND_CALLBACK,0,pointer,status,count,pointer);
        }
    } else {
        if(!__atomic_exchange_n(&state->callback_probe,1,__ATOMIC_ACQ_REL))
            enqueue_full(KIND_CALLBACK,0,pointer,status,count,pointer);
    }
    ORIGINAL_T3(reply);
}

/* Refresh the RAM mirror from the persisted bank 8, set id 0x413 to mode
 * 4, then route the getter to the mirror -- the Ruling 11 order. Until
 * the flip, getters keep serving the bank-8 route; after it the mirror
 * equals bank 8 except the one mode byte. The flash mapping is only
 * read. Every step is idempotent, so repeated init calls are harmless;
 * neither the code cave nor the boot data mirror is written. */
static void enable_vrdb_recording(void) {
    volatile u8 *dst=(volatile u8 *)VRDB_SETADS_MIRROR;
    const volatile u8 *src=(const volatile u8 *)VRDB_BANK8_BASE;
    for(u32 i=0;i<VRDB_COPY_BYTES;i++) dst[i]=src[i];
    *(volatile u8 *)(VRDB_SETADS_MIRROR+VRDB_SETADS_ID)=(u8)VRDB_MODE;
    *(volatile u32 *)VRDB_SETADS_FLAGS8|=0x40u;
}

/* The replaced instruction at 0x41150BA0 was a tail branch to this stock
 * initializer. The descriptor is still in x0 at that site. */
__attribute__((used)) u64 gyro_init_hook(void *stock_descriptor) {
    u64 result=ORIGINAL_INIT(stock_descriptor);
    if(result) {
        init_state();
        enable_vrdb_recording();
    }
    return result;
}

/* 0x40D17728 marshals the same three arguments to 0x40CA1A4C. The stock
 * callback has no confirmed return value, so mode 1 starts the diagnostic
 * window on entry; mode 0 or 2 closes it. These are MAIN-side call markers,
 * not proof that the file open succeeded or that the movie was finalized. */
__attribute__((used)) s64 gyro_movie_hook(const void *file,u32 mode) {
    s64 result=ORIGINAL_MOVIE_OPEN((const void *)0xA031C06F0ul,file,mode);
    State *s=state;
    if(__atomic_load_n(&s->ready,__ATOMIC_ACQUIRE)!=READY) return result;
    __atomic_fetch_add(&s->movie_calls,1,__ATOMIC_RELAXED);
    __atomic_store_n(&s->last_movie_mode,mode,__ATOMIC_RELAXED);
    if(mode==1)
        __atomic_fetch_add(&s->movie_mode1_calls,1,__ATOMIC_RELAXED);
    else if(mode==0 || mode==2)
        __atomic_fetch_add(&s->movie_end_calls,1,__ATOMIC_RELAXED);
    if(mode==1 && !s->disabled) {
        if(enqueue(KIND_OPEN,0,mode,0))
            __atomic_store_n(&s->active,1,__ATOMIC_RELEASE);
    } else if((mode==0 || mode==2) && __atomic_exchange_n(&s->active,0,__ATOMIC_ACQ_REL)) {
        __atomic_store_n(&s->close_pending,1,__ATOMIC_RELEASE);
        enqueue(KIND_CLOSE,0,mode,0);
        SIGNAL_TASK(s->task,WRITER_EVENT);
    }
    return result;
}
