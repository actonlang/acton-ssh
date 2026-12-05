#include <unistd.h>

void sshQ_db_resumeQ___ext_init__() {
}

int64_t sshQ_db_resumeQ_process_id() {
    return (int64_t)getpid();
}

B_NoneType sshQ_db_resumeQ_block_ready(int64_t pid) {
    if ((int64_t)getpid() != pid)
        return B_None;
    // Straight to the file, as this thread never returns to the RTS
    static const char ready[] = "READY\n";
    ssize_t n = write(1, ready, sizeof(ready) - 1);
    (void)n;
    for (;;)
        sleep(1);
}
