PROG=ldns-zone-digest

OBJS=simple.o merkle.o merkle3.o hashtbl.o ${PROG}.o
OBJS_DBG=${OBJS:%.o=%-debug.o}
CPPFLAGS=-Wall -g
LDFLAGS=-lldns -lcrypto


all: ${PROG} ${PROG}-debug

${PROG}: ${PROG}.o ${OBJS}
	${CC} -g -o $@ ${OBJS} ${LDFLAGS}

${PROG}-debug: ${PROG}-debug.o ${OBJS_DBG}
	${CC} -g -o $@ ${OBJS_DBG} ${LDFLAGS}

%.o: %.c
	${CC} -c ${CPPFLAGS} -o $@ $<

%-debug.o: %.c
	${CC} -c ${CPPFLAGS} -DDEBUG=1 -o $@ $<

clean:
	rm -fv ${OBJS}
	rm -fv ${OBJS_DBG}
	rm -fv ${PROG}
