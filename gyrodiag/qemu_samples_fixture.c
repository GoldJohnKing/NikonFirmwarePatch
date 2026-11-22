/* QEMU-only producer. This file is never included in an update package.
 * It supplies known bytes at the successful-response capture boundary.
 * Protocol transport and natural movie-boundary triggering are bypassed. */
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long u64;

#define STATE 0xA02816000ul
#define FIXTURE (STATE+0x1e00)
#define WORD(a) (*(volatile u32 *)(u64)(a))
#define BYTE(a) (*(volatile u8 *)(u64)(a))
#define QWORD(a) (*(volatile u64 *)(u64)(a))
#define CREATE_TASK ((void (*)(void *,void (*)(u32),u32,void *))0x40c0020cul)
#define RUN_TASK ((void (*)(void *))0x40c00298ul)
#define SIGNAL_TASK ((void (*)(void *,u32))0x40c002a0ul)
#define WAIT_EVENT ((int (*)(void *,u32,u32 *,u32))0x40d2bdacul)
#define INIT ((u64 (*)(void *))H6_INIT)
#define CAPTURE ((void (*)(const void *))H6_CAPTURE)
#define DISPATCH ((void (*)(const void *,const void *))H6_DISPATCH)
#define ENQUEUE ((int (*)(u32,const u8 *,u32,u32))H6_ENQUEUE)
#define STATUS WORD(FIXTURE+0xc0)
#define PRODUCED WORD(FIXTURE+0xc4)
#define FAILED WORD(FIXTURE+0xc8)

static void producer(u32 events);

__attribute__((used,section(".text.entry")))
u64 qemu_samples_entry(void *descriptor) {
    u64 result=INIT(descriptor);
    if(!result || WORD(STATE+0x120)!=0x31445947u || STATUS) return result;
    for(u32 i=0;i<0x1c;i++) BYTE(FIXTURE+0x60+i)=BYTE(STATE+0x60+i);
    const char *name="GyrTest";
    for(u32 i=0;i<8;i++) BYTE(FIXTURE+0x6d+i)=(u8)name[i];
    STATUS=1;
    CREATE_TASK((void *)FIXTURE,producer,2,(void *)(FIXTURE+0x60));
    if((int)WORD(FIXTURE)<=0 || (int)WORD(FIXTURE+0x38)<=0) {
        FAILED=1; STATUS=0xff; return result;
    }
    RUN_TASK((void *)FIXTURE);
    SIGNAL_TASK((void *)FIXTURE,2);
    return result;
}

static void pause_ms(u32 milliseconds) {
    u32 events=0;
    WAIT_EVENT((void *)(FIXTURE+0x38),2,&events,milliseconds);
}

static u64 ticks(void) {
    u64 result;
    __asm__ volatile("isb; mrs %0,cntpct_el0" : "=r"(result) :: "memory");
    return result;
}

static void producer(u32 events) {
    (void)events;
    STATUS=2;
    u32 retries=0;
    while(!(WORD(STATE+0x174)&1)) {
        if(++retries>500) { FAILED=2; STATUS=0xff; return; }
        pause_ms(10);
    }
    /* The h7 test deliberately omits a movie-open marker. The production
     * writer must create a continuous stream from the first sample. */
    STATUS=3;
    u32 old_type=WORD(0xA03B93664ul);
    u8 old_status=BYTE(0xA03B9366Cul);
    u8 *reply=(u8 *)0xA03B8B040ul;
    u8 context[0x150];
    for(u32 i=0;i<sizeof(context);i++) context[i]=0;
    WORD((u64)context+0x144)=3;
    BYTE((u64)context+0x14c)=1;
    DISPATCH(context,reply);
    BYTE((u64)context+0x14c)=0;
    DISPATCH(context,reply);
    WORD((u64)context+0x144)=2;
    BYTE((u64)context+0x14c)=1;
    DISPATCH(context,reply);
    WORD((u64)context+0x144)=3;
    DISPATCH(context,reply+1);
    DISPATCH(context,reply);
    WORD(0xA03B93664ul)=3;
    BYTE(0xA03B9366Cul)=1;
    for(u32 i=0;i<64;i++) {
        for(u32 j=0;j<0x98;j++) reply[j]=(u8)(i*17+j*3+29);
        const char *magic="QEMUTEST";
        for(u32 j=0;j<8;j++) reply[j]=(u8)magic[j];
        for(u32 j=0;j<4;j++) reply[8+j]=(u8)(i>>(j*8));
        u32 slot=WORD(0xA03B92A38ul)&7;
        QWORD(0xA03B92810ul+(u64)slot*8)=ticks()/24;
        DISPATCH(context,reply);
        CAPTURE(reply);
        /* Immediate buffer reuse must not corrupt the queued copy. */
        for(u32 j=0;j<0x98;j++) reply[j]=0xe7;
        PRODUCED=i+1;
        pause_ms(20);
    }
    WORD(0xA03B93664ul)=old_type;
    BYTE(0xA03B9366Cul)=old_status;
    __atomic_store_n((u32 *)(STATE+0x114),0,__ATOMIC_RELEASE);
    __atomic_store_n((u32 *)(STATE+0x128),1,__ATOMIC_RELEASE);
    if(!ENQUEUE(3,0,2,0)) { FAILED=4; STATUS=0xff; return; }
    SIGNAL_TASK((void *)STATE,2);
    STATUS=4;
    retries=0;
    while(WORD(STATE+0x104)!=WORD(STATE+0x108) ||
          (int)WORD(STATE+0x12c)!=-1 || WORD(STATE+0x170)) {
        if(++retries>500) { FAILED=5; STATUS=0xff; return; }
        pause_ms(10);
    }
    STATUS=WORD(STATE+0x11c)?0xff:5;
}
