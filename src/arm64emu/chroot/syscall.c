/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* Syscall dispatch: arm64 ABI (x8 = nr, x0..x5 = args, result -> x0).
 * Handlers live in sys_*.c grouped by area; unimplemented syscalls return
 * -ENOSYS with a one-shot warning naming the syscall (except the designed
 * -ENOSYS set that libcs probe and fall back from). */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>

#include "sys.h"
#include "strace.h"
#include "ptrace.h"

/* sys_file.c */
SYSDEF(openat); SYSDEF(close); SYSDEF(read); SYSDEF(write);
SYSDEF(readv); SYSDEF(writev); SYSDEF(pread64); SYSDEF(pwrite64);
SYSDEF(preadv); SYSDEF(pwritev); SYSDEF(preadv2); SYSDEF(pwritev2);
SYSDEF(lseek); SYSDEF(fstat); SYSDEF(newfstatat); SYSDEF(faccessat);
SYSDEF(name_to_handle_at);
SYSDEF(readlinkat); SYSDEF(getdents64); SYSDEF(ioctl); SYSDEF(fcntl);
SYSDEF(dup); SYSDEF(dup3); SYSDEF(pipe2); SYSDEF(getcwd); SYSDEF(chdir);
SYSDEF(fchdir); SYSDEF(chroot); SYSDEF(mknodat); SYSDEF(mkdirat); SYSDEF(unlinkat); SYSDEF(renameat);
SYSDEF(renameat2); SYSDEF(symlinkat); SYSDEF(linkat); SYSDEF(ftruncate);
SYSDEF(fchmod); SYSDEF(fchmodat); SYSDEF(fchownat); SYSDEF(fchown);
SYSDEF(utimensat); SYSDEF(fsync); SYSDEF(fdatasync); SYSDEF(sendfile);
SYSDEF(sync); SYSDEF(syncfs); SYSDEF(readahead);
SYSDEF(mount); SYSDEF(pivot_root); SYSDEF(seccomp); SYSDEF(umount2);
SYSDEF(fallocate); SYSDEF(statfs); SYSDEF(fstatfs); SYSDEF(truncate);
SYSDEF(statx); SYSDEF(ppoll); SYSDEF(pselect6); SYSDEF(splice);
SYSDEF(copy_file_range); SYSDEF(flock); SYSDEF(faccessat2);
SYSDEF(sync_file_range); SYSDEF(eventfd2);
SYSDEF(inotify_init1); SYSDEF(inotify_add_watch); SYSDEF(inotify_rm_watch);
SYSDEF(epoll_create1); SYSDEF(epoll_ctl); SYSDEF(epoll_pwait);
SYSDEF(setxattr); SYSDEF(lsetxattr); SYSDEF(fsetxattr);
SYSDEF(getxattr); SYSDEF(lgetxattr); SYSDEF(fgetxattr);
SYSDEF(listxattr); SYSDEF(llistxattr); SYSDEF(flistxattr);
SYSDEF(removexattr); SYSDEF(lremovexattr); SYSDEF(fremovexattr);

/* sys_mm.c */
SYSDEF(brk); SYSDEF(mmap); SYSDEF(munmap); SYSDEF(mprotect);
SYSDEF(madvise); SYSDEF(mremap); SYSDEF(msync); SYSDEF(mincore);
SYSDEF(mlock); SYSDEF(mlock2); SYSDEF(munlock); SYSDEF(mlockall);
SYSDEF(shmget); SYSDEF(shmat); SYSDEF(shmdt); SYSDEF(shmctl);
SYSDEF(semget); SYSDEF(semop); SYSDEF(semtimedop); SYSDEF(semctl);
SYSDEF(msgget); SYSDEF(msgsnd); SYSDEF(msgrcv); SYSDEF(msgctl);
SYSDEF(munlockall);

/* sys_proc.c */
SYSDEF(exit); SYSDEF(exit_group); SYSDEF(getpid); SYSDEF(getppid);
SYSDEF(getuid); SYSDEF(geteuid); SYSDEF(getgid); SYSDEF(getegid);
SYSDEF(gettid); SYSDEF(set_tid_address); SYSDEF(set_robust_list);
SYSDEF(get_robust_list);
SYSDEF(uname); SYSDEF(clone); SYSDEF(execve); SYSDEF(execveat); SYSDEF(wait4);
SYSDEF(setpgid); SYSDEF(getpgid); SYSDEF(setsid); SYSDEF(getsid);
SYSDEF(unshare); SYSDEF(setns);
SYSDEF(prctl); SYSDEF(getgroups); SYSDEF(setgroups); SYSDEF(umask);
SYSDEF(setuid); SYSDEF(setgid); SYSDEF(setresuid); SYSDEF(setresgid);
SYSDEF(getresuid); SYSDEF(getresgid); SYSDEF(setreuid); SYSDEF(setregid);
SYSDEF(setfsuid); SYSDEF(setfsgid);
SYSDEF(getpriority); SYSDEF(setpriority); SYSDEF(sched_yield);
SYSDEF(sched_getparam); SYSDEF(sched_setparam);
SYSDEF(sched_setscheduler); SYSDEF(sched_getscheduler);
SYSDEF(sched_getaffinity); SYSDEF(sched_setaffinity);
SYSDEF(sched_get_priority_max); SYSDEF(sched_get_priority_min);
SYSDEF(sched_rr_get_interval);
SYSDEF(getrusage); SYSDEF(times); SYSDEF(waitid);
SYSDEF(process_vm_readv); SYSDEF(process_vm_writev);

/* sys_sig.c */
SYSDEF(rt_sigaction); SYSDEF(rt_sigprocmask); SYSDEF(rt_sigreturn);
SYSDEF(sigaltstack); SYSDEF(kill); SYSDEF(tkill); SYSDEF(tgkill);
SYSDEF(rt_sigpending); SYSDEF(rt_sigsuspend); SYSDEF(rt_sigtimedwait);
SYSDEF(rt_sigqueueinfo); SYSDEF(rt_tgsigqueueinfo); SYSDEF(pidfd_send_signal);
SYSDEF(pidfd_open); SYSDEF(pidfd_getfd); SYSDEF(signalfd4);

/* sys_time.c */
SYSDEF(clock_gettime); SYSDEF(clock_getres); SYSDEF(clock_nanosleep);
SYSDEF(gettimeofday); SYSDEF(nanosleep); SYSDEF(setitimer); SYSDEF(getitimer);
SYSDEF(timerfd_create); SYSDEF(timerfd_settime); SYSDEF(timerfd_gettime);
SYSDEF(timer_create); SYSDEF(timer_settime); SYSDEF(timer_gettime);
SYSDEF(timer_getoverrun); SYSDEF(timer_delete);

/* sys_misc.c */
SYSDEF(getrandom); SYSDEF(getrlimit); SYSDEF(setrlimit); SYSDEF(prlimit64);
SYSDEF(sysinfo); SYSDEF(futex); SYSDEF(membarrier); SYSDEF(getcpu);
SYSDEF(sethostname); SYSDEF(syslog); SYSDEF(personality); SYSDEF(capget);
SYSDEF(capset); SYSDEF(memfd_create);

/* sys_net.c */
SYSDEF(socket); SYSDEF(socketpair); SYSDEF(bind); SYSDEF(connect);
SYSDEF(listen); SYSDEF(accept); SYSDEF(accept4); SYSDEF(getsockname);
SYSDEF(getpeername); SYSDEF(sendto); SYSDEF(recvfrom); SYSDEF(shutdown);
SYSDEF(setsockopt); SYSDEF(getsockopt); SYSDEF(sendmsg); SYSDEF(recvmsg);
SYSDEF(sendmmsg); SYSDEF(recvmmsg);

/* more sys_file.c / sys_misc.c */
SYSDEF(fadvise64); SYSDEF(keyctl); SYSDEF(add_key); SYSDEF(request_key);

/* sys_ptrace.c */
SYSDEF(ptrace);

static const struct {
    u16 nr;
    sysfn fn;
    const char *name;
} defs[] = {
    { G_NR_getcwd, sys_getcwd, "getcwd" },
    { G_NR_dup, sys_dup, "dup" },
    { G_NR_dup3, sys_dup3, "dup3" },
    { G_NR_fcntl, sys_fcntl, "fcntl" },
    { G_NR_ioctl, sys_ioctl, "ioctl" },
    { G_NR_mknodat, sys_mknodat, "mknodat" },
    { G_NR_mkdirat, sys_mkdirat, "mkdirat" },
    { G_NR_unlinkat, sys_unlinkat, "unlinkat" },
    { G_NR_symlinkat, sys_symlinkat, "symlinkat" },
    { G_NR_linkat, sys_linkat, "linkat" },
    { G_NR_renameat, sys_renameat, "renameat" },
    { G_NR_renameat2, sys_renameat2, "renameat2" },
    { G_NR_statfs, sys_statfs, "statfs" },
    { G_NR_fstatfs, sys_fstatfs, "fstatfs" },
    { G_NR_truncate, sys_truncate, "truncate" },
    { G_NR_ftruncate, sys_ftruncate, "ftruncate" },
    { G_NR_fallocate, sys_fallocate, "fallocate" },
    { G_NR_faccessat, sys_faccessat, "faccessat" },
    { G_NR_faccessat2, sys_faccessat2, "faccessat2" },
    { G_NR_chdir, sys_chdir, "chdir" },
    { G_NR_fchdir, sys_fchdir, "fchdir" },
    { G_NR_chroot, sys_chroot, "chroot" },
    { G_NR_mount, sys_mount, "mount" },
    { G_NR_pivot_root, sys_pivot_root, "pivot_root" },
    { G_NR_seccomp, sys_seccomp, "seccomp" },
    { G_NR_umount2, sys_umount2, "umount2" },
    { G_NR_fchmod, sys_fchmod, "fchmod" },
    { G_NR_fchmodat, sys_fchmodat, "fchmodat" },
    { G_NR_fchownat, sys_fchownat, "fchownat" },
    { G_NR_fchown, sys_fchown, "fchown" },
    { G_NR_openat, sys_openat, "openat" },
    { G_NR_close, sys_close, "close" },
    { G_NR_pipe2, sys_pipe2, "pipe2" },
    { G_NR_getdents64, sys_getdents64, "getdents64" },
    { G_NR_lseek, sys_lseek, "lseek" },
    { G_NR_read, sys_read, "read" },
    { G_NR_write, sys_write, "write" },
    { G_NR_readv, sys_readv, "readv" },
    { G_NR_writev, sys_writev, "writev" },
    { G_NR_pread64, sys_pread64, "pread64" },
    { G_NR_pwrite64, sys_pwrite64, "pwrite64" },
    { G_NR_preadv, sys_preadv, "preadv" },
    { G_NR_pwritev, sys_pwritev, "pwritev" },
    { G_NR_preadv2, sys_preadv2, "preadv2" },
    { G_NR_pwritev2, sys_pwritev2, "pwritev2" },
    { G_NR_sendfile, sys_sendfile, "sendfile" },
    { G_NR_ppoll, sys_ppoll, "ppoll" },
    { G_NR_pselect6, sys_pselect6, "pselect6" },
    { G_NR_splice, sys_splice, "splice" },
    { G_NR_copy_file_range, sys_copy_file_range, "copy_file_range" },
    { G_NR_readlinkat, sys_readlinkat, "readlinkat" },
    { G_NR_newfstatat, sys_newfstatat, "newfstatat" },
    { G_NR_name_to_handle_at, sys_name_to_handle_at, "name_to_handle_at" },
    { G_NR_fstat, sys_fstat, "fstat" },
    { G_NR_fsync, sys_fsync, "fsync" },
    { G_NR_fdatasync, sys_fdatasync, "fdatasync" },
    { G_NR_sync, sys_sync, "sync" },
    { G_NR_syncfs, sys_syncfs, "syncfs" },
    { G_NR_readahead, sys_readahead, "readahead" },
    { G_NR_utimensat, sys_utimensat, "utimensat" },
    { G_NR_statx, sys_statx, "statx" },
    { G_NR_flock, sys_flock, "flock" },
    { G_NR_sync_file_range, sys_sync_file_range, "sync_file_range" },
    { G_NR_eventfd2, sys_eventfd2, "eventfd2" },
    { G_NR_inotify_init1, sys_inotify_init1, "inotify_init1" },
    { G_NR_inotify_add_watch, sys_inotify_add_watch, "inotify_add_watch" },
    { G_NR_inotify_rm_watch, sys_inotify_rm_watch, "inotify_rm_watch" },
    { G_NR_epoll_create1, sys_epoll_create1, "epoll_create1" },
    { G_NR_epoll_ctl, sys_epoll_ctl, "epoll_ctl" },
    { G_NR_epoll_pwait, sys_epoll_pwait, "epoll_pwait" },
    { G_NR_setxattr, sys_setxattr, "setxattr" },
    { G_NR_lsetxattr, sys_lsetxattr, "lsetxattr" },
    { G_NR_fsetxattr, sys_fsetxattr, "fsetxattr" },
    { G_NR_getxattr, sys_getxattr, "getxattr" },
    { G_NR_lgetxattr, sys_lgetxattr, "lgetxattr" },
    { G_NR_fgetxattr, sys_fgetxattr, "fgetxattr" },
    { G_NR_listxattr, sys_listxattr, "listxattr" },
    { G_NR_llistxattr, sys_llistxattr, "llistxattr" },
    { G_NR_flistxattr, sys_flistxattr, "flistxattr" },
    { G_NR_removexattr, sys_removexattr, "removexattr" },
    { G_NR_lremovexattr, sys_lremovexattr, "lremovexattr" },
    { G_NR_fremovexattr, sys_fremovexattr, "fremovexattr" },

    { G_NR_brk, sys_brk, "brk" },
    { G_NR_mmap, sys_mmap, "mmap" },
    { G_NR_munmap, sys_munmap, "munmap" },
    { G_NR_mprotect, sys_mprotect, "mprotect" },
    { G_NR_madvise, sys_madvise, "madvise" },
    { G_NR_mremap, sys_mremap, "mremap" },
    { G_NR_msync, sys_msync, "msync" },
    { G_NR_mincore, sys_mincore, "mincore" },
    /* System V shared memory (sys_ipc.c) */
    { G_NR_shmget, sys_shmget, "shmget" },
    { G_NR_shmat, sys_shmat, "shmat" },
    { G_NR_shmdt, sys_shmdt, "shmdt" },
    { G_NR_shmctl, sys_shmctl, "shmctl" },
    { G_NR_semget, sys_semget, "semget" },
    { G_NR_semop, sys_semop, "semop" },
    { G_NR_semtimedop, sys_semtimedop, "semtimedop" },
    { G_NR_semctl, sys_semctl, "semctl" },
    { G_NR_msgget, sys_msgget, "msgget" },
    { G_NR_msgsnd, sys_msgsnd, "msgsnd" },
    { G_NR_msgrcv, sys_msgrcv, "msgrcv" },
    { G_NR_msgctl, sys_msgctl, "msgctl" },
    { G_NR_mlock, sys_mlock, "mlock" },
    { G_NR_mlock2, sys_mlock2, "mlock2" },
    { G_NR_munlock, sys_munlock, "munlock" },
    { G_NR_mlockall, sys_mlockall, "mlockall" },
    { G_NR_munlockall, sys_munlockall, "munlockall" },

    { G_NR_exit, sys_exit, "exit" },
    { G_NR_exit_group, sys_exit_group, "exit_group" },
    { G_NR_getpid, sys_getpid, "getpid" },
    { G_NR_getppid, sys_getppid, "getppid" },
    { G_NR_getuid, sys_getuid, "getuid" },
    { G_NR_geteuid, sys_geteuid, "geteuid" },
    { G_NR_getgid, sys_getgid, "getgid" },
    { G_NR_getegid, sys_getegid, "getegid" },
    { G_NR_gettid, sys_gettid, "gettid" },
    { G_NR_set_tid_address, sys_set_tid_address, "set_tid_address" },
    { G_NR_set_robust_list, sys_set_robust_list, "set_robust_list" },
    { G_NR_get_robust_list, sys_get_robust_list, "get_robust_list" },
    { G_NR_uname, sys_uname, "uname" },
    { G_NR_clone, sys_clone, "clone" },
    { G_NR_execve, sys_execve, "execve" },
    { G_NR_execveat, sys_execveat, "execveat" },
    { G_NR_wait4, sys_wait4, "wait4" },
    { G_NR_waitid, sys_waitid, "waitid" },
    { G_NR_ptrace, sys_ptrace, "ptrace" },
    { G_NR_process_vm_readv, sys_process_vm_readv, "process_vm_readv" },
    { G_NR_process_vm_writev, sys_process_vm_writev, "process_vm_writev" },
    { G_NR_setpgid, sys_setpgid, "setpgid" },
    { G_NR_getpgid, sys_getpgid, "getpgid" },
    { G_NR_setsid, sys_setsid, "setsid" },
    { G_NR_getsid, sys_getsid, "getsid" },
    { G_NR_unshare, sys_unshare, "unshare" },
    { G_NR_setns, sys_setns, "setns" },
    { G_NR_prctl, sys_prctl, "prctl" },
    { G_NR_getgroups, sys_getgroups, "getgroups" },
    { G_NR_setgroups, sys_setgroups, "setgroups" },
    { G_NR_umask, sys_umask, "umask" },
    { G_NR_setuid, sys_setuid, "setuid" },
    { G_NR_setgid, sys_setgid, "setgid" },
    { G_NR_setresuid, sys_setresuid, "setresuid" },
    { G_NR_setresgid, sys_setresgid, "setresgid" },
    { G_NR_getresuid, sys_getresuid, "getresuid" },
    { G_NR_getresgid, sys_getresgid, "getresgid" },
    { G_NR_setreuid, sys_setreuid, "setreuid" },
    { G_NR_setregid, sys_setregid, "setregid" },
    { G_NR_setfsuid, sys_setfsuid, "setfsuid" },
    { G_NR_setfsgid, sys_setfsgid, "setfsgid" },
    { G_NR_getpriority, sys_getpriority, "getpriority" },
    { G_NR_setpriority, sys_setpriority, "setpriority" },
    { G_NR_sched_yield, sys_sched_yield, "sched_yield" },
    { G_NR_sched_getparam, sys_sched_getparam, "sched_getparam" },
    { G_NR_sched_setparam, sys_sched_setparam, "sched_setparam" },
    { G_NR_sched_setscheduler, sys_sched_setscheduler, "sched_setscheduler" },
    { G_NR_sched_getscheduler, sys_sched_getscheduler, "sched_getscheduler" },
    { G_NR_sched_getaffinity, sys_sched_getaffinity, "sched_getaffinity" },
    { G_NR_sched_setaffinity, sys_sched_setaffinity, "sched_setaffinity" },
    { G_NR_sched_get_priority_max, sys_sched_get_priority_max, "sched_get_priority_max" },
    { G_NR_sched_get_priority_min, sys_sched_get_priority_min, "sched_get_priority_min" },
    { G_NR_sched_rr_get_interval, sys_sched_rr_get_interval, "sched_rr_get_interval" },
    { G_NR_getrusage, sys_getrusage, "getrusage" },
    { G_NR_times, sys_times, "times" },

    { G_NR_rt_sigaction, sys_rt_sigaction, "rt_sigaction" },
    { G_NR_rt_sigprocmask, sys_rt_sigprocmask, "rt_sigprocmask" },
    { G_NR_rt_sigreturn, sys_rt_sigreturn, "rt_sigreturn" },
    { G_NR_rt_sigpending, sys_rt_sigpending, "rt_sigpending" },
    { G_NR_rt_sigsuspend, sys_rt_sigsuspend, "rt_sigsuspend" },
    { G_NR_rt_sigtimedwait, sys_rt_sigtimedwait, "rt_sigtimedwait" },
    { G_NR_sigaltstack, sys_sigaltstack, "sigaltstack" },
    { G_NR_kill, sys_kill, "kill" },
    { G_NR_tkill, sys_tkill, "tkill" },
    { G_NR_tgkill, sys_tgkill, "tgkill" },
    { G_NR_rt_sigqueueinfo, sys_rt_sigqueueinfo, "rt_sigqueueinfo" },
    { G_NR_rt_tgsigqueueinfo, sys_rt_tgsigqueueinfo, "rt_tgsigqueueinfo" },
    { G_NR_pidfd_send_signal, sys_pidfd_send_signal, "pidfd_send_signal" },
    { G_NR_pidfd_open, sys_pidfd_open, "pidfd_open" },
    { G_NR_pidfd_getfd, sys_pidfd_getfd, "pidfd_getfd" },
    { G_NR_signalfd4, sys_signalfd4, "signalfd4" },

    { G_NR_clock_gettime, sys_clock_gettime, "clock_gettime" },
    { G_NR_clock_getres, sys_clock_getres, "clock_getres" },
    { G_NR_clock_nanosleep, sys_clock_nanosleep, "clock_nanosleep" },
    { G_NR_gettimeofday, sys_gettimeofday, "gettimeofday" },
    { G_NR_nanosleep, sys_nanosleep, "nanosleep" },
    { G_NR_setitimer, sys_setitimer, "setitimer" },
    { G_NR_getitimer, sys_getitimer, "getitimer" },
    { G_NR_timerfd_create, sys_timerfd_create, "timerfd_create" },
    { G_NR_timerfd_settime, sys_timerfd_settime, "timerfd_settime" },
    { G_NR_timerfd_gettime, sys_timerfd_gettime, "timerfd_gettime" },
    { G_NR_timer_create, sys_timer_create, "timer_create" },
    { G_NR_timer_settime, sys_timer_settime, "timer_settime" },
    { G_NR_timer_gettime, sys_timer_gettime, "timer_gettime" },
    { G_NR_timer_getoverrun, sys_timer_getoverrun, "timer_getoverrun" },
    { G_NR_timer_delete, sys_timer_delete, "timer_delete" },

    { G_NR_getrandom, sys_getrandom, "getrandom" },
    { G_NR_getrlimit, sys_getrlimit, "getrlimit" },
    { G_NR_setrlimit, sys_setrlimit, "setrlimit" },
    { G_NR_prlimit64, sys_prlimit64, "prlimit64" },
    { G_NR_sysinfo, sys_sysinfo, "sysinfo" },
    { G_NR_futex, sys_futex, "futex" },
    { G_NR_memfd_create, sys_memfd_create, "memfd_create" },

    { G_NR_socket, sys_socket, "socket" },
    { G_NR_socketpair, sys_socketpair, "socketpair" },
    { G_NR_bind, sys_bind, "bind" },
    { G_NR_connect, sys_connect, "connect" },
    { G_NR_listen, sys_listen, "listen" },
    { G_NR_accept, sys_accept, "accept" },
    { G_NR_accept4, sys_accept4, "accept4" },
    { G_NR_getsockname, sys_getsockname, "getsockname" },
    { G_NR_getpeername, sys_getpeername, "getpeername" },
    { G_NR_sendto, sys_sendto, "sendto" },
    { G_NR_recvfrom, sys_recvfrom, "recvfrom" },
    { G_NR_shutdown, sys_shutdown, "shutdown" },
    { G_NR_setsockopt, sys_setsockopt, "setsockopt" },
    { G_NR_getsockopt, sys_getsockopt, "getsockopt" },
    { G_NR_sendmsg, sys_sendmsg, "sendmsg" },
    { G_NR_recvmsg, sys_recvmsg, "recvmsg" },
    { G_NR_sendmmsg, sys_sendmmsg, "sendmmsg" },
    { G_NR_recvmmsg, sys_recvmmsg, "recvmmsg" },
    { G_NR_fadvise64, sys_fadvise64, "fadvise64" },
    { G_NR_keyctl, sys_keyctl, "keyctl" },
    { G_NR_add_key, sys_add_key, "add_key" },
    { G_NR_request_key, sys_request_key, "request_key" },
    { G_NR_membarrier, sys_membarrier, "membarrier" },
    { G_NR_getcpu, sys_getcpu, "getcpu" },
    { G_NR_sethostname, sys_sethostname, "sethostname" },
    { G_NR_syslog, sys_syslog, "syslog" },
    { G_NR_personality, sys_personality, "personality" },
    { G_NR_capget, sys_capget, "capget" },
    { G_NR_capset, sys_capset, "capset" },
};

static sysfn table[G_NR_MAX];
static const char *names[G_NR_MAX];

/* Syscalls whose correct emulated behavior IS a silent -ENOSYS: calls libcs
 * probe for and gracefully fall back from, plus everything not meaningfully
 * emulatable in a user-mode chroot (privileged, host-global, or introspection
 * the interpreter cannot honor). None of these is ever forwarded to the host
 * — on Android most are seccomp-blocked and would SIGSYS. */
static const u16 quiet_enosys[] = {
    /* libc probe-and-fallback */
    G_NR_rseq, G_NR_clone3, G_NR_openat2, G_NR_close_range,
    G_NR_io_uring_setup, G_NR_io_uring_enter, G_NR_io_uring_register,
    G_NR_statmount, G_NR_listmount, G_NR_mseal, G_NR_cachestat,
    G_NR_futex_waitv, G_NR_epoll_pwait2, G_NR_fchmodat2,
    G_NR_process_madvise, G_NR_membarrier /* handled, listed for symmetry */,
    G_NR_futex_wake, G_NR_futex_wait, G_NR_futex_requeue,
    /* The kernel's own way back into an interrupted sleep, which the emulator
     * has no use for (syscall_wait_begin); the native tier asks for it at its
     * start (blocklist.c), this mode being what its suite runs it under. */
    G_NR_restart_syscall,
    /* mount / namespaces (mount/umount2/chroot are emulated in sys_file.c —
     * bind mounts and guest re-root; unshare/setns fake success in sys_proc.c
     * — so they are handled, not ENOSYS'd) */
    G_NR_open_tree, G_NR_move_mount, G_NR_fsopen, G_NR_fsconfig,
    G_NR_fsmount, G_NR_fspick, G_NR_mount_setattr,
    /* privileged / system-global */
    G_NR_vhangup, G_NR_quotactl, G_NR_acct, G_NR_kexec_load,
    G_NR_init_module, G_NR_delete_module, G_NR_reboot, G_NR_setdomainname,
    G_NR_swapon, G_NR_swapoff, G_NR_finit_module, G_NR_kexec_file_load,
    /* clock setting */
    G_NR_clock_settime, G_NR_settimeofday, G_NR_adjtimex, G_NR_clock_adjtime,
    /* security / introspection */
    G_NR_kcmp, G_NR_bpf, G_NR_pkey_mprotect,
    G_NR_io_pgetevents,
    G_NR_landlock_create_ruleset, G_NR_memfd_secret, G_NR_process_mrelease,
    G_NR_map_shadow_stack, G_NR_lsm_get_self_attr, G_NR_lsm_set_self_attr,
    G_NR_lsm_list_modules,
    /* NUMA / memory placement */
    G_NR_remap_file_pages, G_NR_mbind, G_NR_get_mempolicy, G_NR_set_mempolicy,
    G_NR_set_mempolicy_home_node,
};

/* Trace names for known syscalls that have no handler (they resolve to -ENOSYS,
 * so they are absent from defs[]). Without this the trace would label them "?";
 * with it a guest probing e.g. rseq/clone3/openat2 shows the real name. This is
 * display-only — it grants no handler and does not change ENOSYS behavior. The
 * name is just the G_NR_ suffix; adding a real handler later moves the syscall
 * into defs[] (which carries its own name), so drop its row here then. */
static const struct { u16 nr; const char *name; } sysname_extra[] = {
    { G_NR_acct, "acct" }, { G_NR_adjtimex, "adjtimex" }, { G_NR_bpf, "bpf" },
    { G_NR_cachestat, "cachestat" }, { G_NR_clock_adjtime, "clock_adjtime" },
    { G_NR_clock_settime, "clock_settime" }, { G_NR_clone3, "clone3" },
    { G_NR_close_range, "close_range" }, { G_NR_delete_module, "delete_module" },
    { G_NR_epoll_pwait2, "epoll_pwait2" }, { G_NR_fanotify_init, "fanotify_init" },
    { G_NR_fchmodat2, "fchmodat2" }, { G_NR_finit_module, "finit_module" },
    { G_NR_fsconfig, "fsconfig" }, { G_NR_fsmount, "fsmount" },
    { G_NR_fsopen, "fsopen" }, { G_NR_fspick, "fspick" },
    { G_NR_futex_requeue, "futex_requeue" }, { G_NR_futex_wait, "futex_wait" },
    { G_NR_futex_waitv, "futex_waitv" }, { G_NR_futex_wake, "futex_wake" },
    { G_NR_get_mempolicy, "get_mempolicy" }, { G_NR_init_module, "init_module" },
    { G_NR_io_pgetevents, "io_pgetevents" }, { G_NR_io_uring_enter, "io_uring_enter" },
    { G_NR_io_uring_register, "io_uring_register" }, { G_NR_io_uring_setup, "io_uring_setup" },
    { G_NR_kcmp, "kcmp" }, { G_NR_kexec_file_load, "kexec_file_load" },
    { G_NR_kexec_load, "kexec_load" },
    { G_NR_landlock_create_ruleset, "landlock_create_ruleset" },
    { G_NR_listmount, "listmount" }, { G_NR_lsm_get_self_attr, "lsm_get_self_attr" },
    { G_NR_lsm_list_modules, "lsm_list_modules" },
    { G_NR_lsm_set_self_attr, "lsm_set_self_attr" },
    { G_NR_map_shadow_stack, "map_shadow_stack" }, { G_NR_mbind, "mbind" },
    { G_NR_memfd_secret, "memfd_secret" }, { G_NR_mount_setattr, "mount_setattr" },
    { G_NR_move_mount, "move_mount" }, { G_NR_mq_open, "mq_open" },
    { G_NR_mseal, "mseal" },
    { G_NR_openat2, "openat2" },
    { G_NR_open_tree, "open_tree" },
    { G_NR_pkey_mprotect, "pkey_mprotect" }, { G_NR_process_madvise, "process_madvise" },
    { G_NR_process_mrelease, "process_mrelease" },
    { G_NR_quotactl, "quotactl" }, { G_NR_reboot, "reboot" },
    { G_NR_remap_file_pages, "remap_file_pages" },
    { G_NR_restart_syscall, "restart_syscall" }, { G_NR_rseq, "rseq" },
    { G_NR_sched_getattr, "sched_getattr" }, { G_NR_sched_setattr, "sched_setattr" },
    { G_NR_setdomainname, "setdomainname" }, { G_NR_set_mempolicy, "set_mempolicy" },
    { G_NR_set_mempolicy_home_node, "set_mempolicy_home_node" },
    { G_NR_settimeofday, "settimeofday" },
    { G_NR_statmount, "statmount" },
    { G_NR_swapoff, "swapoff" }, { G_NR_swapon, "swapon" }, { G_NR_tee, "tee" },
    { G_NR_userfaultfd, "userfaultfd" },
    { G_NR_vhangup, "vhangup" }, { G_NR_vmsplice, "vmsplice" },
};

/* ---- the emulator's held descriptors, named by the guest -----------------
 *
 * The descriptors the emulator keeps in the guest's table for long -- the
 * rootfs, for the session, and each bound socket's directory, for the
 * binding (path.c, "the rootfs, held") -- are, to the guest, numbers with
 * nothing open at them, and the host would answer for one whatever an O_PATH
 * directory answers. Most calls refuse an O_PATH descriptor anyway, EBADF, as if it were
 * not open (fdget); those that take one (fstat, fstatfs, fchdir, every *at
 * call's dirfd, SCM_RIGHTS) would have shown it. So a call that names it as
 * a descriptor is answered EBADF here, before its handler -- every call, from
 * the --strace-full table that types every implemented call's arguments
 * (strace_fd_args), with the kernel's exceptions: a dirfd is looked at only
 * for a relative or empty path (utimensat's NULL included), an anonymous
 * mmap ignores its descriptor, and dup3's newfd is the guest's to take (the
 * handler moves or gives up ours), so dup3 is its handler's to judge whole
 * (EINVAL before EBADF). waitid names a pidfd as an id. Close, dup, fcntl and
 * dup3 say so again where they act (sys_file.c), under the guard that keeps
 * the number from moving meanwhile; SCM_RIGHTS's descriptors are judged
 * where the message is converted (sys_net.c, cmsg_g2h), and pidfd_getfd's,
 * another process's, against that process's own (sys_proc.c). */
static u8 g_fdargs[G_NR_MAX], g_dirargs[G_NR_MAX];

static int names_held(CPU *c, u64 nr, const u64 *av) {
    if (nr >= G_NR_MAX) return 0;
    u8 fm = g_fdargs[nr], dm = g_dirargs[nr];
    if (!(fm | dm) && nr != G_NR_waitid) return 0;
    if (nr == G_NR_waitid) return (s32)av[0] == G_P_PIDFD && path_held((s32)av[1]);
    for (int i = 0; i < 6; i++) {
        if (!((fm | dm) & (1u << i)) || !path_held((s32)av[i])) continue;
        if (fm & (1u << i)) {
            if (nr == G_NR_mmap && (av[3] & 0x20 /* MAP_ANONYMOUS */)) continue;
            return 1;
        }
        if ((dm & (1u << i)) && i < 5) {
            /* The path first, as the kernel's getname does: a bad one is the
             * handler's EFAULT. */
            if (!av[i + 1]) {
                if (nr == G_NR_utimensat) return 1;   /* the descriptor itself */
                continue;
            }
            char ch;
            if (copy_from_guest(c, &ch, av[i + 1], 1) < 0) continue;
            if (ch != '/') return 1;
        }
    }
    return 0;
}

static void table_init(void) {
    for (size_t i = 0; i < sizeof defs / sizeof defs[0]; i++) {
        table[defs[i].nr] = defs[i].fn;
        names[defs[i].nr] = defs[i].name;
    }
    strace_fd_args(g_fdargs, g_dirargs, G_NR_MAX);
    g_fdargs[G_NR_dup3] = 0;   /* its handler's whole (above) */
    /* Names only (no handler) for the known-but-unimplemented syscalls. */
    for (size_t i = 0; i < sizeof sysname_extra / sizeof sysname_extra[0]; i++)
        names[sysname_extra[i].nr] = sysname_extra[i].name;
}

void syscall_return(CPU *c, u64 ret) { c->x[0] = ret; }

/* ---- restarting a syscall the guest must not see interrupted --------------
 *
 * The emulator reserves one host signal for its own control channel (a tracer's
 * ATTACH/SEIZE/INTERRUPT kick, a tracee's wake of its tracer, execve's de_thread
 * call-out) and installs it *without* SA_RESTART on purpose: interrupting
 * whatever host syscall a thread is blocked in is how it gets that thread back
 * to a run-loop boundary where the request can be served.
 *
 * The kernel does the same thing to a task it stops -- and then resumes the
 * syscall. Handing the guest the EINTR instead makes the emulator's internals
 * observable: a `sleep` cut short the moment `strace -p` attached (busybox sleep
 * does not loop on EINTR, so it just exited), a poll that returned early, a read
 * of nothing. Measured against the native host, the same binary under
 * SEIZE+INTERRUPT saw `nanosleep -> -1 EINTR rem=2.699` where the host, which
 * restarts via ERESTART_RESTARTBLOCK, returned 0.
 *
 * So a dispatch that ended in EINTR *because of our own signal*, with no guest
 * signal delivered to account for it, rewinds to the SVC and runs again. The PC
 * test is what separates "just returned from that syscall" from a stale flag: a
 * guest signal delivered at this same boundary has either built a frame (PC =
 * handler) or already rewound for SA_RESTART (PC = the SVC), and in both cases
 * the guest's own disposition decides, not this.
 *
 * A restarted call must not restart its *timeout* as well, or a 5 s poll
 * interrupted at 4 s would wait 9 s. syscall_wait_begin lets a timed wait
 * subtract what earlier attempts already spent; g_tls.sc_waited_ns accumulates
 * that across however many times we rewind, and resets on the first dispatch
 * that is not a restart.
 *
 * Nor may a tracer see it. Under PTRACE_SYSCALL the interrupted call showed
 * its exit stop, the restart code in x0, and the rewound SVC a new entry: a
 * pair the kernel, which never left the call, does not show -- strace printed
 * `read(...) = ? ERESTARTSYS` and the read again for the SIGCHLD of a child
 * whose parent ignores it, which no kernel even sends. So the dispatcher holds
 * that exit stop back (thread.h, sc_exit_owed), and the rewound SVC goes on
 * with the call: no entry stop, no filter, its number (sc_resume). Unless a
 * stop comes first -- a tracer's INTERRUPT, a signal it is to see: the kernel
 * did leave the call then, and its tracer sees the exit stop ahead of that
 * stop (syscall_owed_exit) and the restart after it as a call made anew. */
void syscall_restart_internal(CPU *c) {
    g_sig_selfintr = 0;
    if (!g_tls.sc_ret_eintr || c->pc != g_tls.sc_svc_pc + 4) return;
    /* Charge this attempt's wait to the accumulator before rewinding. */
    if (g_tls.sc_wait_t0) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        u64 t1 = (u64)now.tv_sec * 1000000000ULL + (u64)now.tv_nsec;
        if (t1 > g_tls.sc_wait_t0) g_tls.sc_waited_ns += t1 - g_tls.sc_wait_t0;
        g_tls.sc_wait_t0 = 0;
    }
    c->pc = g_tls.sc_svc_pc;
    c->x[0] = g_tls.sc_restart_x0;
    g_tls.sc_ret_eintr = 0;
    g_tls.sc_restarted = 1;
    /* With nothing seen since the call came back -- no stop, no trap, no
     * signal taken -- the kernel never left it: the SVC goes on with it
     * (syscall_dispatch, thread.h). Otherwise it is do_signal's restart, a
     * call made anew: an entry stop, the filter, x8's number. */
    g_tls.sc_resume = !g_tls.sc_seen;
}

/* A call syscall_restart_internal rewound is, as far as the guest can tell,
 * still the call in progress until the SVC is dispatched again -- the rewind
 * is the emulator's, invisible. A boundary reached in between (a signal, a
 * tracer's INTERRUPT, landing after the rewind and before the SVC's re-entry)
 * must find it as a moment later it would have, inside the host syscall:
 * interrupted by us, EINTR in hand. The delivery that follows then decides it
 * by the guest's rules -- EINTR for a call that answers one, a restart, a
 * handler's frame -- and, left to itself, it is rewound again. Found at the
 * SVC with the rewind not yet dispatched, a tracer's INTERRUPT trapped ahead
 * of a call that no longer looked interrupted, which the SVC then made anew:
 * an epoll_wait ran to its timeout where the kernel's returns EINTR. */
void syscall_unrewind(CPU *c) {
    if (!g_tls.sc_restarted || c->pc != g_tls.sc_svc_pc) return;
    c->pc = g_tls.sc_svc_pc + 4;
    c->x[0] = (u64)(s64)-EINTR;
    g_tls.sc_ret_eintr = 1;
    g_sig_selfintr = 1;
    g_tls.sc_resume = 0;   /* the next rewind decides again */
}

/* syscall_trace_exit: the exit stop of the call in progress, x0 showing its
 * result -- an interrupted call's restart code, as the kernel's tracer sees
 * it -- and then let the tracer inspect or override it. A code left as it
 * was is the interruption still; another restart code is the one do_signal
 * goes by; anything else is the call's answer, restarted by nothing.
 * Returns the result the call now has. */
static u64 sc_exit_stop(CPU *c, int *intr, s64 *rcode, u64 ret) {
    c->x[0] = *intr ? (u64)*rcode : ret;
    ptrace_report_syscall(c, 1);
    s64 now = (s64)c->x[0];
    if (*intr && now == *rcode) {
        ret = (u64)(s64)-EINTR;
    } else if (*intr && sc_rcode_restarts(now)) {
        *rcode = now;
    } else {
        *intr = 0;
        ret = (u64)now;
    }
    return ret;
}

/* Out of the call, its exit stop past. do_signal restarts only a call it
 * finds in progress (in_syscall): one whose number a tracer made -1 at the
 * exit stop is not, and its code reaches user space as it is. Whatever stops
 * come on the way back to user space are get_signal's, after do_signal's
 * forget_syscall. The interruption is noted so a pending signal -- or one of
 * the emulator's own interruptions (syscall_restart_internal) -- can rewind
 * the SVC: x0 stays -EINTR, the code (sc_rcode) deciding what the kernel
 * would do with it, as the exit stop left it. The instruction count marks
 * the way back to user space, where a stop shows the restart do_signal has
 * set up (syscall_restart_view). Returns the call's result. */
static u64 sc_leave(CPU *c, int intr, s64 rcode, u64 ret) {
    if (UNLIKELY(intr && g_ptrace_scno == -1)) {
        if (rcode != -EINTR) ret = (u64)rcode;
        intr = 0;
    }
    ptrace_leave_syscall();
    g_tls.sc_ret_eintr = intr;
    g_tls.sc_rcode = rcode;
    g_tls.sc_icount = c->icount;
    return ret;
}

/* The exit stop the dispatcher held back from a call the emulator's own
 * signal interrupted (thread.h, sc_exit_owed), paid to the stop that is
 * taking the thread out of the call after all (pt_stop): a tracer's
 * INTERRUPT, a signal it is to see, a group stop. The kernel's tracer sees
 * the call's exit stop first -- its restart code in x0, the call's number --
 * and the stop after it. Found back at the SVC a rewind left it at, the call
 * is the interrupted one still (syscall_unrewind). Nothing is owed to a
 * tracer that is gone. */
void syscall_owed_exit(CPU *c) {
    g_tls.sc_exit_owed = 0;
    if (!g_ptrace_syscall_armed || g_ptrace_in_call) return;
    syscall_unrewind(c);
    if (!g_tls.sc_ret_eintr || c->pc != g_tls.sc_svc_pc + 4) return;
    int intr = 1;
    s64 rcode = g_tls.sc_rcode;
    ptrace_enter_syscall((s32)g_tls.sc_nr);
    u64 ret = sc_exit_stop(c, &intr, &rcode, (u64)(s64)-EINTR);
    c->x[0] = sc_leave(c, intr, rcode, ret);
}

/* do_signal's half of a restart, as a stop on the way back to user space
 * shows it. The kernel's do_signal finds the call's restart code in x0 and,
 * before get_signal takes a single stop, rewinds pc to the SVC and puts
 * orig_x0 back: a tracer at a signal-delivery stop, a group stop or an
 * INTERRUPT trap sees the call about to be made again, as it was made --
 * whatever it changed at the entry stop -- and what it leaves there is what
 * the restart is made with, unless a handler without SA_RESTART turns it into
 * EINTR. The emulator decides the restart later, at the delivery, from x0 =
 * -EINTR just past the SVC (sc_restart_wanted, syscall_restart_internal); so
 * the stop is shown the kernel's registers and the emulator's are put back
 * after it, the tracer's x0 kept as the restart's (sc_restart_x0) -- or, if
 * it sent the thread elsewhere, no restart at all. Only on the way back from
 * the call, which no guest instruction since tells (sc_icount), and only for
 * a code do_signal restarts from. The two used to show the emulator's own:
 * pc past the SVC, x0 -EINTR. */
int syscall_restart_view(CPU *c) {
    if (!g_tls.sc_ret_eintr || !sc_rcode_restarts(g_tls.sc_rcode) ||
        c->pc != g_tls.sc_svc_pc + 4 || c->icount != g_tls.sc_icount ||
        (s64)c->x[0] != -EINTR)
        return 0;
    if (!g_tls.sc_shown) {
        g_tls.sc_shown = 1;
        g_tls.sc_restart_x0 = g_tls.sc_orig_x0;
    }
    c->pc = g_tls.sc_svc_pc;
    c->x[0] = g_tls.sc_restart_x0;
    return 1;
}

void syscall_restart_unview(CPU *c) {
    if (c->pc == g_tls.sc_svc_pc) {
        g_tls.sc_restart_x0 = c->x[0];
        c->pc = g_tls.sc_svc_pc + 4;
        c->x[0] = (u64)(s64)-EINTR;
    } else {
        g_tls.sc_ret_eintr = 0;   /* "a debugger has chosen to restart at a different PC" */
    }
}

/* Called by a blocking handler once it has the host-form timeout in hand, just
 * before it sleeps. Shrinks a *relative* timeout by what earlier attempts at
 * this same call already waited, and starts this attempt's stopwatch. Pass NULL
 * to start the stopwatch alone -- an untimed wait, or a caller doing its own
 * arithmetic on a timeout this cannot represent. Absolute deadlines need none of
 * this (re-reading the same deadline is already exact) and do not call it. */
void syscall_wait_begin_g(GTimespec *ts) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) == 0)
        g_tls.sc_wait_t0 = (u64)now.tv_sec * 1000000000ULL + (u64)now.tv_nsec;
    if (!ts || !g_tls.sc_waited_ns) return;
    /* Saturating: a span past 2^64 ns is "never", and subtracting what an
     * earlier attempt waited from it leaves "never" (sys.h). Multiplied
     * out, 2^60 seconds wrapped to 0 and a restarted nanosleep of that span
     * -- a tracer's attach is what restarts one -- returned at once. */
    u64 want = span_ns_sat((u64)ts->tv_sec, (u64)ts->tv_nsec);
    if (want == UINT64_MAX) return;
    u64 left = want > g_tls.sc_waited_ns ? want - g_tls.sc_waited_ns : 0;
    ts->tv_sec = (s64)(left / 1000000000ULL);
    ts->tv_nsec = (s64)(left % 1000000000ULL);
}

/* The same, for a span held as the host holds one. */
void syscall_wait_begin(struct timespec *ts) {
    if (!ts) { syscall_wait_begin_g(NULL); return; }
    GTimespec g = { (s64)ts->tv_sec, (s64)ts->tv_nsec };
    syscall_wait_begin_g(&g);
    ts->tv_sec = (time_t)g.tv_sec;      /* no more than it was */
    ts->tv_nsec = (long)g.tv_nsec;
}

/* The same, for the millisecond timeouts of poll/epoll_wait. A negative value
 * is "wait forever" and a zero one "do not wait": neither is shrinkable, and
 * zero must stay zero or a restart would turn a poll into a sleep. */
void syscall_wait_begin_ms(int *ms) {
    struct timespec ts;
    if (!ms || *ms <= 0) { syscall_wait_begin(NULL); return; }
    ts.tv_sec = *ms / 1000;
    ts.tv_nsec = (long)(*ms % 1000) * 1000000L;
    syscall_wait_begin(&ts);
    /* Round the remainder up: coming back a millisecond early is the very thing
     * this machinery exists to stop. */
    u64 left = ((u64)ts.tv_sec * 1000000000ULL + (u64)ts.tv_nsec + 999999ULL)
               / 1000000ULL;
    *ms = (int)left;
}

/* ...and for one held in nanoseconds, which no host time_t has to carry: a
 * negative one is "wait forever" and a zero one "do not wait", neither of
 * them shrunk. Returns what is left of it. */
s64 syscall_wait_begin_ns(s64 ns) {
    syscall_wait_begin(NULL);
    if (ns <= 0 || !g_tls.sc_waited_ns) return ns;
    return (u64)ns > g_tls.sc_waited_ns ? ns - (s64)g_tls.sc_waited_ns : 0;
}

void syscall_dispatch(CPU *c) {
    static int initialized;
    if (!initialized) { table_init(); initialized = 1; }

    struct Machine *m = c->m;

    /* The SVC a rewind of the emulator's own left the thread at, with nothing
     * seen since (syscall_restart_internal): the call it interrupted, going
     * on -- the kernel never left it. No entry stop, no filter, and the
     * number and orig_x0 it was made with, which x8 and x0 need not show (a
     * tracer may have changed the number at the entry stop). Any other
     * dispatch is a call of its own, and an exit stop still owed by then has
     * no stop left to precede (thread.h). */
    int cont = g_tls.sc_resume && c->pc - 4 == g_tls.sc_svc_pc;
    g_tls.sc_resume = 0;
    g_tls.sc_exit_owed = 0;

    /* el0_svc_common: the call is x8's low 32 bits as the SVC finds them, an
     * int -- regs->syscallno (g_ptrace_scno), which from here on is the
     * number, x8 never being read again: a tracer changes the call through
     * NT_ARM_SYSTEM_CALL (a change of x8 is a change of x8), and the number
     * above 32 bits is no part of it. -1 is no call. With syscall work to do
     * -- a stop to report, a filter to run -- such a call answers what x0
     * holds after it, which is -ENOSYS unless a tracer leaves another, and
     * the tracer sees it at the entry stop; with none, it is an unknown
     * number, -ENOSYS too. */
    s32 scno = cont ? (s32)g_tls.sc_nr : (s32)(u32)c->x[8];
    ptrace_enter_syscall(scno);
    /* ...and regs->orig_x0: x0 as the SVC found it, before anything below
     * changes it -- what seccomp judges as the first argument, what a
     * RET_TRAP puts back, what a restart the kernel shows starts from
     * (thread.h). */
    if (!cont) g_tls.sc_orig_x0 = c->x[0];
    int scwork = g_ptrace_syscall_armed ||
                 __atomic_load_n(&m->seccomp_mode, __ATOMIC_RELAXED);
    if (UNLIKELY(scno == -1) && scwork) c->x[0] = (u64)(s64)-ENOSYS;

    /* ptrace syscall-entry stop: a tracer that issued PTRACE_SYSCALL parks the
     * tracee here and may rewrite the arguments, or the call (-1 to cancel
     * it), before it runs. Read the register file and the number afterwards
     * so those edits take effect. Gated on a near-always-zero int so the
     * untraced hot path is unchanged. */
    if (UNLIKELY(g_ptrace_syscall_armed) && !cont) {
        ptrace_report_syscall(c, 0);
        /* Left the stop because another thread's execve is dismantling this
         * thread group: the kernel's SIGKILL ends a traced stop too, and the
         * call it was stopped at the entry of is never made. The safepoint
         * the run loop reaches next is where this thread goes. */
        if (dethread_callout(c->m)) { ptrace_leave_syscall(); return; }
        /* ...and orig_x0 is x0 as the tracer left it, for a call that is
         * made (e057b9477232, "arm64: syscall: Ensure saved x0 is kept in-sync
         * with tracer updates", in every stable kernel): what seccomp judges
         * and what a restart starts from. Kept so as the tracer writes it
         * (ptracetab.c, pt_orig_x0_sync); this is the after-the-stop half. */
        if (g_ptrace_scno != -1) g_tls.sc_orig_x0 = c->x[0];
    }

    u64 nr = (u64)(s64)g_ptrace_scno;
    u64 a0 = c->x[0], a1 = c->x[1], a2 = c->x[2],
        a3 = c->x[3], a4 = c->x[4], a5 = c->x[5];

    /* Restart bookkeeping: the SVC is 4 bytes before the resume PC. */
    g_tls.sc_svc_pc = c->pc - 4;
    g_tls.sc_nr = nr;
    /* Only an interruption that lands from here on interrupted *this* call; one
     * already flagged was serviced, or is about to be, at a boundary. */
    g_sig_selfintr = 0;
    g_tls.sc_chld_open = 0;
    u32 takes = sig_chld_takes();
    g_tls.sc_wait_t0 = 0;
    /* A call reached by rewinding keeps the wait it has already served; any
     * other dispatch is a fresh call, including the next turn of a guest loop
     * around this very SVC. */
    if (g_tls.sc_restarted) g_tls.sc_restarted = 0;
    else                    g_tls.sc_waited_ns = 0;

    /* --strace-full: snapshot string/array args before the handler runs, since
     * execve/execveat replace the address space on success. strace_pre fills in
     * snap (left uninitialized here to keep the non-full path off the hook).
     * The decoder only looks: an argument pointing under a stack must not grow
     * it (nogrow), since the call itself may never touch that memory. */
    u64 av[6] = { a0, a1, a2, a3, a4, a5 };
    StraceSnap snap;
    if (m->strace_full) {
        g_tls.nogrow = 1;
        strace_pre(c, nr, av, &snap);
        g_tls.nogrow = 0;
    }

    /* seccomp-BPF, after the ptrace entry stop (a tracer may have rewritten the
     * number the filter is meant to judge) and before the handler, which is the
     * kernel's order. Gated on a mode byte that is zero for every guest that
     * never installed a filter. The first argument the filter is given is
     * orig_x0 (syscall_get_arguments), not x0: a call of -1's -ENOSYS is no
     * business of it, and a tracer's change at the entry stop reaches it
     * through orig_x0 (synced above). */
    s64 scret = 0;
    u16 sctrap = 0;   /* SECCOMP_RET_DATA of a trapping filter -> si_errno */
    int scskip = 0;   /* 1 = filtered out, 2 = filtered out + SIGSYS to deliver */
    if (UNLIKELY(__atomic_load_n(&m->seccomp_mode, __ATOMIC_RELAXED)) && !cont) {
        u64 sd[6] = { g_tls.sc_orig_x0, a1, a2, a3, a4, a5 };
        scskip = seccomp_gate(c, nr, sd, &scret, &sctrap, 0);
    }
    if (UNLIKELY(scskip == 3)) {
        /* Allowed after a PTRACE_EVENT_SECCOMP stop: the call is what the
         * tracer left, in the registers and in its number. */
        scskip = 0;
        nr = (u64)(s64)g_ptrace_scno;
        g_tls.sc_orig_x0 = c->x[0];   /* the same resync after this stop */
        a0 = c->x[0]; a1 = c->x[1]; a2 = c->x[2];
        a3 = c->x[3]; a4 = c->x[4]; a5 = c->x[5];
        av[0] = a0; av[1] = a1; av[2] = a2; av[3] = a3; av[4] = a4; av[5] = a5;
        g_tls.sc_nr = nr;
    }
    /* The x0 a restart nobody is shown is made with: the call's own. An
     * interruption of the emulator's is invisible to the guest -- no kernel
     * would have made it -- and the call goes on as it was (thread.h). */
    g_tls.sc_restart_x0 = a0;
    g_tls.sc_shown = 0;

    sysfn fn = (nr < G_NR_MAX) ? table[nr] : NULL;
    u64 ret;
    if (scskip) {
        ret = (u64)scret;   /* filtered out: the call never runs */
    } else if (nr == (u64)-1 && scwork) {
        ret = c->x[0];   /* no call: x0 as the tracer left it, or -ENOSYS */
    } else if (fn && UNLIKELY(names_held(c, nr, av))) {
        ret = (u64)(s64)-EBADF;   /* the emulator's held set: not open, to the guest */
    } else if (fn) {
        /* A handler may block for a long time (read, wait4, futex), and while it
         * does this thread cannot run generated code, so its D-TLB must stop
         * holding retired host backing back — otherwise a sibling that maps and
         * unmaps in a loop grows the emulator without bound (mem.c, published
         * epochs). Handlers reach guest memory only through translate(), which
         * re-checks the generation itself, so the window is safe to disown. */
        as_tlb_block_begin();
        /* Its pointers are this thread's, judged by its tagged-address ABI
         * (mem.c, uaddr_tag_refused). */
        g_tls.uaccess = 1;
        g_tls.xfer_hole = 0;
        ret = fn(c, a0, a1, a2, a3, a4, a5);
        g_tls.uaccess = 0;
        as_tlb_block_end();
    } else {
        /* Past the advertised kernel's last syscall (6.1: set_mempolicy_home_node)
         * the answer is that kernel's own, ENOSYS, and nothing to report: libcs
         * and runtimes probe the newer calls and fall back, as they must on a
         * real 6.1 (uname, /proc/version). */
        int quiet = nr > G_NR_set_mempolicy_home_node;
        for (size_t i = 0; i < sizeof quiet_enosys / sizeof quiet_enosys[0]; i++)
            if (quiet_enosys[i] == nr) { quiet = 1; break; }
        if (!quiet) {
            /* One line per syscall number per process. The test and the mark
             * are one atomic step: guest threads share this table, and a plain
             * read-modify-write of it is a data race -- two threads printing
             * the same line is the harmless outcome, one losing the other's
             * mark is the one that makes the trace repeat forever. */
            static char warned[G_NR_MAX];
            if (nr < G_NR_MAX && emu_notice_on() &&
                !__atomic_test_and_set(&warned[nr], __ATOMIC_RELAXED)) {
                emu_noticef("arm64emu: unimplemented syscall %llu at pc=0x%llx\n",
                            (unsigned long long)nr, (unsigned long long)c->pc);
            }
        }
        ret = (u64)(s64)-ENOSYS;
    }

    /* A call that ran and came back EINTR was interrupted -- by a signal of
     * the guest's, or one of the emulator's own (syscall_restart_internal) --
     * and the kernel's would have come back with the code do_signal restarts
     * it by (sc_restart_code). Not a call filtered out, which never ran, nor
     * one whose number is -1 by now (rt_sigreturn forgets its own). */
    int intr = (s64)ret == -EINTR && !scskip && fn && g_ptrace_scno != -1;
    if (UNLIKELY(intr && !g_sig_selfintr)) sig_chld_stolen(takes);
    s64 rcode = intr ? sc_restart_code(c, nr, a0) : 0;

    /* ptrace syscall-exit stop (sc_exit_stop): publish the result in x0 so
     * the tracer's GETREGSET sees it, and let the tracer override it. An
     * auto-attached fork child skips one exit stop (the clone it was born
     * from, which it never entered) to keep the tracer's entry/exit pairing
     * aligned. A call only the emulator's own signal interrupted is one the
     * kernel never left: no exit stop now, and none at all if it goes on
     * unseen -- the stop that takes the thread out of it after all is paid
     * this one first (syscall_owed_exit). */
    if (UNLIKELY(g_ptrace_syscall_armed)) {
        if (g_ptrace_skip_syscall_stop) {
            g_ptrace_skip_syscall_stop = 0;
        } else if (intr && g_sig_selfintr) {
            g_tls.sc_exit_owed = 1;
        } else {
            ret = sc_exit_stop(c, &intr, &rcode, ret);
        }
    }
    /* Out of the call, and the interruption noted (sc_leave) -- settled
     * after the exit stop, so a tracer that overrode the return value
     * decides whether this still counts as interrupted. */
    ret = sc_leave(c, intr, rcode, ret);
    g_tls.sc_seen = 0;   /* from here on, what is seen comes after the call */

    if (m->strace) {
        char namebuf[32];
        const char *name;
        if (nr < G_NR_MAX && names[nr]) {
            name = names[nr];
        } else {
            /* Unknown number (gap in the defines or nr >= G_NR_MAX): show it
             * embedded rather than a bare "?". */
            snprintf(namebuf, sizeof namebuf, "syscall_%llu", (unsigned long long)nr);
            name = namebuf;
        }
        if (!m->strace_full) {
            fprintf(stderr, "%d %s(%llu,0x%llx,0x%llx,0x%llx,0x%llx,0x%llx,0x%llx) = %lld\n",
                    getpid(), name, (unsigned long long)nr,
                    (unsigned long long)a0, (unsigned long long)a1,
                    (unsigned long long)a2, (unsigned long long)a3,
                    (unsigned long long)a4, (unsigned long long)a5,
                    (long long)(s64)ret);
        } else {
            g_tls.nogrow = 1;
            strace_log(c, nr, name, av, ret, &snap);
            g_tls.nogrow = 0;
        }
    }
    syscall_return(c, ret);

    /* An rt_sigreturn that refused its frame: the SIGSEGV is delivered on
     * the way back to user space, after the exit stop, with the call's 0 in
     * x0 -- the kernel's order (sig_return). */
    if (UNLIKELY(g_tls.badframe)) sig_badframe_deliver(c);

    /* SECCOMP_RET_TRAP: now that the result is in x0, the SIGSYS frame
     * captures it and the guest's handler runs with x0..x2 as its arguments;
     * sigreturn restores the result the guest then observes. */
    if (UNLIKELY(scskip == 2))
        sig_deliver_seccomp_trap(c, sctrap, (s32)nr);
}
