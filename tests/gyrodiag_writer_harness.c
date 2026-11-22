#define GYRODIAG_HOST_TEST
#define BODYVR_REPLY_ADDRESS ((u64)test_reply)
#include "../gyrodiag/firmware.c"
#include <stdio.h>

static void reset(void) {
    memset(test_window,0,sizeof(test_window));
    memset(test_context,0,sizeof(test_context));
    memset(test_reply,0,sizeof(test_reply));
    memset(test_files,0,sizeof(test_files));
    memset(test_file_size,0,sizeof(test_file_size));
    test_service=test_mounted=test_fs_calls=test_create_calls=0;
    test_short_write=test_close_error=test_create_error=test_lookup_error=0;
    test_fd=-1;
    test_bodyvr_type=3;
    test_bodyvr_status=1;
    state->boot_magic=0xa5;
    init_state();
}

int main(void) {
    /* The response dispatcher is observed before its stock status/type
     * branches. Repeated state is counted without filling the sample queue. */
    reset();
    u32 type=3;
    memcpy(test_context+0x144,&type,sizeof(type));
    test_context[0x14c]=1;
    gyro_dispatch_stage_hook(test_context,test_reply);
    for(int i=0;i<10;i++) gyro_dispatch_stage_hook(test_context,test_reply);
    test_context[0x14c]=0;
    gyro_dispatch_stage_hook(test_context,test_reply);
    type=2;
    memcpy(test_context+0x144,&type,sizeof(type));
    test_context[0x14c]=1;
    gyro_dispatch_stage_hook(test_context,test_reply);
    type=3;
    memcpy(test_context+0x144,&type,sizeof(type));
    gyro_dispatch_stage_hook(test_context,test_reply+1);
    gyro_dispatch_stage_hook(test_context,test_reply);
    assert(state->dispatch_count==15 && state->dispatch_record_attempts==5);
    assert(state->head==6);
    const u32 expected_status[]={0x301,0x300,0x201,0x301,0x301};
    const u32 expected_counts[]={1,12,13,14,15};
    const u32 reply_pointer=(u32)(u64)test_reply;
    const u32 expected_pointers[]={reply_pointer,reply_pointer,reply_pointer,
                                   reply_pointer+1,reply_pointer};
    for(u32 i=0;i<5;i++) {
        const u8 *record=state->ring[i+1];
        u32 sequence,status,trace_count,trace_value;
        memcpy(&sequence,record+8,sizeof(sequence));
        memcpy(&status,record+16,sizeof(status));
        memcpy(&trace_count,record+56,sizeof(trace_count));
        memcpy(&trace_value,record+60,sizeof(trace_value));
        assert(record[6]==KIND_DISPATCH && sequence==i+1);
        assert(status==expected_status[i] && trace_count==expected_counts[i]);
        assert(trace_value==expected_pointers[i]);
    }
    gyro_sample_hook(test_reply);
    assert(state->callback_count==1 && state->sample_count==1);
    assert(state->ring[6][6]==KIND_PROBE && state->ring[7][6]==KIND_SAMPLE);
    gyro_sample_hook(test_reply+1);
    gyro_sample_hook(test_reply+1);
    assert(state->pointer_mismatch_count==2 && state->callback_probe==1);

    /* An unstarted service must see no I/O. Three pending probes must not
     * occupy the ring, even across many timed retries. */
    reset();
    assert(enqueue(KIND_REQUEST,0,17,3));
    assert(enqueue(KIND_PROBE,0,0,0x301));
    for(int i=0;i<100;i++) writer_once(i?0:WRITER_EVENT);
    assert(test_fs_calls==0 && state->head==state->tail);
    assert(state->probe_pending==7 && state->io_error==0 && !state->disabled);
    test_service=1;
    for(int i=0;i<100;i++) writer_once(0);
    assert(test_fs_calls==0 && state->probe_pending==7);
    assert(state->probe_attempts[0]==0 && state->card_deferred==100);
    test_mounted=1;
    writer_once(0);
    assert(state->probe_written==7 && !state->probe_pending);
    assert(test_create_calls==3 && state->io_error==0);
    for(int i=0;i<3;i++) assert(test_file_size[i]==288);

    /* A second power-on starts its name search at zero. Existing bytes are
     * preserved and the new BOOT file uses the next available name. */
    u8 saved[288];
    memcpy(saved,test_files[0],288);
    memset(test_window,0,sizeof(test_window));
    state->boot_magic=0xa5;
    init_state();
    writer_once(WRITER_EVENT);
    assert(!memcmp(saved,test_files[0],288));
    assert(test_create_calls==4 && test_file_size[3]==288);

    /* Disk lookup errors must never be treated as an absent file. */
    reset(); test_service=test_mounted=1; test_lookup_error=(int)0x80000001u;
    for(int i=0;i<4;i++) writer_once(i?0:WRITER_EVENT);
    assert(!test_create_calls && !state->probe_pending && state->probe_failed==1);
    assert(state->io_error==PROBE_ATTEMPTS && state->head==state->tail);

    reset(); test_service=test_mounted=1; test_create_error=1;
    for(int i=0;i<4;i++) writer_once(i?0:WRITER_EVENT);
    assert(test_create_calls==PROBE_ATTEMPTS && !state->next_file);
    assert(state->probe_failed==1 && !state->probe_pending && !test_file_size[0]);

    /* An rc=0 short write is still a failure. Each successfully created
     * filename is consumed, so the next retry cannot overwrite its header. */
    reset(); test_service=test_mounted=1; test_short_write=1;
    writer_once(WRITER_EVENT);
    assert(state->probe_pending==1 && !state->probe_written && state->io_error==1);
    assert(state->next_file==1);
    test_short_write=0;
    writer_once(0);
    assert(state->probe_written==1 && !state->probe_pending && test_file_size[1]==288);

    reset(); test_service=test_mounted=1; test_short_write=2;
    writer_once(WRITER_EVENT);
    assert(test_file_size[0]==32 && state->io_error==1 && !state->probe_written);
    test_short_write=0;
    writer_once(0);
    assert(state->probe_written==1 && test_file_size[0]==32 && test_file_size[1]==288);

    /* Close failures are not counted as a completed probe, and retries stop. */
    reset(); test_service=test_mounted=1; test_close_error=1;
    for(int i=0;i<10;i++) writer_once(i?0:WRITER_EVENT);
    assert(state->probe_failed==1 && !state->probe_written && !state->probe_pending);
    assert(test_create_calls==PROBE_ATTEMPTS && state->io_error==PROBE_ATTEMPTS);

    /* A recording error does not prevent an independent request probe. */
    reset(); test_service=test_mounted=1; test_create_error=1;
    writer_once(WRITER_EVENT);
    assert(enqueue(KIND_OPEN,0,1,0));
    writer_once(WRITER_EVENT);
    assert(state->disabled && state->io_error>=1);
    assert(!enqueue(KIND_SAMPLE,0,0,0));
    test_create_error=0;
    assert(enqueue(KIND_REQUEST,0,2,3));
    writer_once(WRITER_EVENT);
    test_service=test_mounted=1;
    writer_once(0);
    assert((state->probe_written&2) && !(state->probe_pending&2) && test_fs_calls>0);

    /* Samples that arrive before the card is ready stay queued. Once the
     * volume appears, the writer opens the stream lazily without a movie
     * boundary marker. */
    u8 deferred_payload[PAYLOAD_BYTES]; memset(deferred_payload,0x29,sizeof(deferred_payload));
    reset();
    assert(enqueue(KIND_SAMPLE,deferred_payload,0x80000007u,0x301));
    writer_once(WRITER_EVENT);
    assert(state->head!=state->tail && !state->disabled && !state->io_error);
    test_service=test_mounted=1;
    writer_once(0);
    assert(state->head==state->tail && state->file_fd>=0);
    assert(test_file_size[1]==64+RECORD_BYTES);
    state->close_pending=1;
    writer_once(0);
    assert(state->file_fd==-1);

    /* Exercise the actual movie stream across two complete ring wraps.
     * This checks FIFO bytes and close handling, not real-time throughput. */
    reset(); test_service=test_mounted=1;
    writer_once(WRITER_EVENT);
    assert(enqueue(KIND_OPEN,0,1,0));
    writer_once(WRITER_EVENT);
    u8 payload[PAYLOAD_BYTES]; memset(payload,0x37,sizeof(payload));
    for(u32 i=0;i<50;i++) {
        assert(enqueue(KIND_SAMPLE,payload,i,0x301));
        if(i%10==9) writer_once(WRITER_EVENT);
    }
    assert(enqueue(KIND_CLOSE,0,2,0));
    writer_once(WRITER_EVENT);
    assert(state->head==state->tail && !state->io_error && !state->dropped);
    assert(test_file_size[1]==64+52*RECORD_BYTES && state->file_fd==-1);
    for(u32 i=0;i<50;i++) {
        const u8 *record=test_files[1]+64+(i+1)*RECORD_BYTES;
        u32 sequence,aux;
        memcpy(&sequence,record+8,4); memcpy(&aux,record+52,4);
        assert(record[6]==KIND_SAMPLE && sequence==i+2 && aux==i);
        assert(!memcmp(record+64,payload,sizeof(payload)));
    }
    puts("gyrodiag writer fault-injection checks passed");
    return 0;
}
