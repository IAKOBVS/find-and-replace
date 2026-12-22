/* Audit repro: interactive TUI busy-loops after EOF/EIO on stdin.
 * Runs find-and-replace in a pty, hangs the pty up (master closed) and
 * measures the child's CPU time. SIGHUP is ignored in the child so the
 * hangup reaches the read() path as EOF/EIO instead of killing it. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static unsigned long long
cpu_ticks(pid_t pid)
{
	char path[64];
	char buf[1024];
	snprintf(path, sizeof path, "/proc/%d/stat", (int)pid);
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		return 0;
	ssize_t n = read(fd, buf, sizeof buf - 1);
	close(fd);
	if (n <= 0)
		return 0;
	buf[n] = '\0';
	char *p = strrchr(buf, ')');
	if (p == NULL)
		return 0;
	unsigned long long ut = 0;
	unsigned long long st = 0;
	int field = 3;
	for (char *tok = strtok(p + 1, " "); tok != NULL; tok = strtok(NULL, " "), ++field) {
		if (field == 14)
			ut = strtoull(tok, NULL, 10);
		if (field == 15) {
			st = strtoull(tok, NULL, 10);
			break;
		}
	}
	return ut + st;
}

int
main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr, "usage: %s PROG\n", argv[0]);
		return 2;
	}
	const char *prog = argv[1];
	char tmpfile[] = "/tmp/opencode/eof-spin-XXXXXX";
	int tfd = mkstemp(tmpfile);
	if (tfd < 0) {
		perror("mkstemp");
		return 2;
	}
	if (write(tfd, "foo\n", 4) != 4)
		return 2;
	close(tfd);

	int master = posix_openpt(O_RDWR | O_NOCTTY);
	if (master < 0 || grantpt(master) != 0 || unlockpt(master) != 0) {
		perror("pty");
		return 2;
	}
	const char *sname = ptsname(master);
	int slave = open(sname, O_RDWR);
	if (slave < 0) {
		perror("slave");
		return 2;
	}
	struct winsize ws = { .ws_row = 24, .ws_col = 80 };
	ioctl(slave, TIOCSWINSZ, &ws);

	pid_t pid = fork();
	if (pid == 0) {
		setsid();
		ioctl(slave, TIOCSCTTY, 0);
		dup2(slave, 0);
		dup2(slave, 1);
		dup2(slave, 2);
		if (slave > 2)
			close(slave);
		close(master);
		signal(SIGHUP, SIG_IGN);
		char *cargv[] = { (char *)prog, "foo", "bar", "-i", "-c", tmpfile, NULL };
		execv(prog, cargv);
		_exit(127);
	}
	close(slave);

	struct pollfd pfd = { .fd = master, .events = POLLIN };
	int got_output = 0;
	for (int i = 0; i < 40 && !got_output; ++i) {
		if (poll(&pfd, 1, 50) > 0) {
			char b[4096];
			if (read(master, b, sizeof b) > 0)
				got_output = 1;
		}
	}
	if (!got_output) {
		fprintf(stderr, "no TUI output, cannot reproduce\n");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		close(master);
		unlink(tmpfile);
		return 1;
	}
	usleep(200000);
	unsigned long long before = cpu_ticks(pid);
	close(master);
	usleep(500000);
	unsigned long long after = cpu_ticks(pid);
	int status;
	pid_t w = waitpid(pid, &status, WNOHANG);
	unsigned long long delta = after - before;
	printf("cpu ticks before=%llu after=%llu delta=%llu child=%s\n", before, after, delta, w == pid ? "exited" : "running");
	if (w == pid) {
		unlink(tmpfile);
		printf("NOT REPRODUCED: child exited after hangup\n");
		return 1;
	}
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	unlink(tmpfile);
	if (delta >= 10) {
		printf("REPRODUCED: busy loop on EOF/EIO (>=10 ticks of CPU in 0.5s)\n");
		return 0;
	}
	printf("NOT REPRODUCED: no CPU spin\n");
	return 1;
}
