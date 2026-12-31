// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

/* Runs the patched clipboard source of guacd between a simulated RDP server and
 * a simulated browser. It checks which texts the RDP server gets, and what the
 * browser is told about them. It is only built and run in the compile stage, and
 * never enters the gateway. */
#include "config.h"

#include "channels/cliprdr.h"
#include "common/clipboard.h"
#include "plugins/channels.h"
#include "rdp.h"
#include "settings.h"

#include <freerdp/channels/cliprdr.h>
#include <freerdp/client/cliprdr.h>
#include <freerdp/event.h>
#include <guacamole/client.h>
#include <guacamole/parser.h>
#include <guacamole/protocol.h>
#include <guacamole/socket.h>
#include <guacamole/stream.h>
#include <guacamole/user.h>
#include <winpr/collections.h>
#include <winpr/user.h>

#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(value) do { if (!(value)) { \
    fprintf(stderr, "clipboard-reports.c:%i: %s\n", __LINE__, #value); exit(1); } } while (0)
/* Both are texts. The line that fails shows what was found instead. */
#define SAME(value, expected) do { const char* found = (value); if (strcmp(found, (expected))) { \
    fprintf(stderr, "clipboard-reports.c:%i: %.200s, not %.200s\n", __LINE__, found, (expected)); exit(1); } } while (0)

#define LIMIT GUAC_COMMON_CLIPBOARD_MAX_LENGTH
#define REPORTS (1 << 20)

static guac_client* client;
static guac_user* user;
static guac_rdp_client* rdp;
static rdp_freerdp_context context;
static wPubSub* events;

/* What the simulated RDP server got from guacd */
static CliprdrClientContext server;
static atomic_uint announced, answered;
static unsigned int confirmed, requested, responses;
static int answer_at_once, last_length;
static char last[LIMIT + 1];

/* What the simulated browser got from guacd */
static guac_parser* parser;
static guac_socket* browser;
static char copied[LIMIT + 1];
static unsigned int texts_copied;

/* The last copy on the RDP server that the browser says it knows, or 0 to say
 * nothing. Normally it knows each one. */
#define EACH 4294967295u
static unsigned int known = EACH;

/* The channel itself is simulated */
int guac_freerdp_channels_load_plugin(rdpContext* rdp_context, const char* name, void* data) {
    CHECK(rdp_context == &context._p && !strcmp(name, "cliprdr") && data == NULL);
    return 0;
}

static void answer(int flags) {
    CLIPRDR_FORMAT_LIST_RESPONSE response = { .common = { .msgType = CB_FORMAT_LIST_RESPONSE, .msgFlags = flags } };
    answered++;
    CHECK(server.ServerFormatListResponse(&server, &response) == CHANNEL_RC_OK);
}
static UINT on_capabilities(CliprdrClientContext* from, const CLIPRDR_CAPABILITIES* capabilities) {
    CHECK(from == &server && capabilities->cCapabilitiesSets == 1);
    return CHANNEL_RC_OK;
}
static UINT on_list(CliprdrClientContext* from, const CLIPRDR_FORMAT_LIST* list) {
    CHECK(from == &server && list->numFormats == 2);
    CHECK(list->formats[0].formatId == CF_TEXT && list->formats[1].formatId == CF_UNICODETEXT);
    announced++;
    if (answer_at_once) answer(CB_RESPONSE_OK);
    return CHANNEL_RC_OK;
}
static UINT on_list_response(CliprdrClientContext* from, const CLIPRDR_FORMAT_LIST_RESPONSE* response) {
    CHECK(from == &server && response->common.msgFlags == CB_RESPONSE_OK);
    confirmed++;
    return CHANNEL_RC_OK;
}
static UINT on_data_request(CliprdrClientContext* from, const CLIPRDR_FORMAT_DATA_REQUEST* request) {
    CHECK(from == &server);
    requested = request->requestedFormatId;
    return CHANNEL_RC_OK;
}
static unsigned int response_fails;
static UINT on_data_response(CliprdrClientContext* from, const CLIPRDR_FORMAT_DATA_RESPONSE* response) {
    CHECK(from == &server && response->common.msgFlags == CB_RESPONSE_OK);
    responses++;
    if (response_fails) return ERROR_INTERNAL_ERROR;
    int step = requested == CF_UNICODETEXT ? 2 : 1, length = (int) response->common.dataLen;
    CHECK(length % step == 0 && length <= LIMIT);
    last_length = length / step;
    for (int i = 0; i < last_length; i++) {
        last[i] = (char) response->requestedFormatData[i * step];
        CHECK(step == 1 || response->requestedFormatData[i * step + 1] == 0);
    }
    last[last_length] = '\0';
    /* Programs read up to the terminator, so each text has one if there is room for it */
    CHECK(last_length == 0 || last_length == LIMIT / step || last[last_length - 1] == '\0');
    return CHANNEL_RC_OK;
}

/* The text that a program on the RDP server gets when it pastes */
static const char* paste_as(unsigned int format) {
    CLIPRDR_FORMAT_DATA_REQUEST request = { .common = { .msgType = CB_FORMAT_DATA_REQUEST }, .requestedFormatId = format };
    unsigned int before = responses;
    requested = format;
    CHECK(server.ServerFormatDataRequest(&server, &request) == CHANNEL_RC_OK && responses == before + 1);
    return last;
}
static const char* paste(void) {
    return paste_as(CF_UNICODETEXT);
}

/* Something is copied on the RDP server */
static void copy_there(unsigned int format) {
    CLIPRDR_FORMAT formats[] = { { .formatId = 49161 }, { .formatId = format } };
    CLIPRDR_FORMAT_LIST list = { .common = { .msgType = CB_FORMAT_LIST }, .numFormats = 2, .formats = formats };
    unsigned int before = confirmed;
    requested = 0;
    CHECK(server.ServerFormatList(&server, &list) == CHANNEL_RC_OK && confirmed == before + 1);
}
/* The RDP server hands over what was copied, as Windows does it */
static void hand_over(const char* text) {
    size_t length = strlen(text) + 1;
    BYTE* data = calloc(length, 2);
    CHECK(data != NULL);
    for (size_t i = 0; i < length; i++) data[i * 2] = (BYTE) text[i];
    CLIPRDR_FORMAT_DATA_RESPONSE response = { .common = { .msgType = CB_FORMAT_DATA_RESPONSE, .msgFlags = CB_RESPONSE_OK,
        .dataLen = (UINT32) length * 2 }, .requestedFormatData = data };
    CHECK(server.ServerFormatDataResponse(&server, &response) == CHANNEL_RC_OK);
    free(data);
}

/* The browser sends a text in parts */
static void begin(guac_stream* stream) {
    char mimetype[64] = "text/plain";
    if (known != 0) snprintf(mimetype, sizeof(mimetype), "text/plain;copies=%u", known);
    memset(stream, 0, sizeof(*stream));
    CHECK(guac_rdp_clipboard_handler(user, stream, mimetype) == 0);
}
static void part(guac_stream* stream, const char* text, size_t length) {
    char data[6048];
    while (length > 0) {
        size_t size = length < sizeof(data) ? length : sizeof(data);
        memcpy(data, text, size);
        CHECK(stream->blob_handler(user, stream, data, (int) size) == 0);
        text += size;
        length -= size;
    }
}
static void end(guac_stream* stream) {
    CHECK(stream->end_handler(user, stream) == 0);
}
static void send_text(const char* text) {
    guac_stream stream;
    begin(&stream);
    part(&stream, text, strlen(text));
    end(&stream);
}

/* What the browser was told since the last call, such as "taken 1, fetched 1".
 * A text that was copied on the RDP server is kept in "copied". The second number
 * of a message is checked here, and left out. */
static const char* reports(void) {
    static char found[REPORTS], value[LIMIT * 2];
    static int ours, stream = -1;
    static unsigned int copies;
    size_t length = 0, size = 0;
    found[0] = '\0';
    guac_socket_flush(user->socket);
    while (guac_parser_read(parser, browser, 0) == 0) {
        if (!strcmp(parser->opcode, "clipboard")) {
            CHECK(parser->argc == 2 && stream == -1);
            stream = atoi(parser->argv[0]);
            ours = !strcmp(parser->argv[1], "application/vnd.hyperwatch.clipboard");
            CHECK(ours || !strcmp(parser->argv[1], "text/plain"));
            size = 0;
        }
        else if (!strcmp(parser->opcode, "blob")) {
            CHECK(parser->argc == 2 && atoi(parser->argv[0]) == stream);
            int more = guac_protocol_decode_base64(parser->argv[1]);
            CHECK(size + more < sizeof(value));
            memcpy(value + size, parser->argv[1], more);
            size += more;
        }
        else {
            CHECK(!strcmp(parser->opcode, "end") && atoi(parser->argv[0]) == stream);
            stream = -1;
            value[size] = '\0';
            if (ours) {
                unsigned int copy = 0;
                char* second = strrchr(value, ' ');
                if (sscanf(value, "copied %*u %u", &copy) == 1) CHECK(copy == ++copies);
                else if (sscanf(value, "crossed %*u %u", &copy) == 1) CHECK(copy == copies);
                else { CHECK(strncmp(value, "copied", 6) && strncmp(value, "crossed", 7)); second = NULL; }
                if (second != NULL) { *second = '\0'; size = strlen(value); }
                CHECK(length + size + 3 < sizeof(found));
                length += snprintf(found + length, sizeof(found) - length, "%s%s", length ? ", " : "", value);
            }
            else {
                CHECK(size < sizeof(copied));
                memcpy(copied, value, size + 1);
                texts_copied++;
            }
        }
    }
    CHECK(stream == -1);
    return found;
}

static void channel(int connected) {
    static char name[] = CLIPRDR_SVC_CHANNEL_NAME, other[] = "rdpsnd";
    if (connected) {
        memset(&server, 0, sizeof(server));
        server.ClientCapabilities = on_capabilities;
        server.ClientFormatList = on_list;
        server.ClientFormatListResponse = on_list_response;
        server.ClientFormatDataRequest = on_data_request;
        server.ClientFormatDataResponse = on_data_response;
        ChannelConnectedEventArgs arguments;
        EventArgsInit(&arguments, "clipboard-reports");
        arguments.name = other;
        arguments.pInterface = &server;
        CHECK(PubSub_OnChannelConnected(events, &context, &arguments) == 1 && server.MonitorReady == NULL);
        arguments.name = name;
        CHECK(PubSub_OnChannelConnected(events, &context, &arguments) == 1 && server.MonitorReady != NULL);
    }
    else {
        ChannelDisconnectedEventArgs arguments;
        EventArgsInit(&arguments, "clipboard-reports");
        arguments.name = name;
        arguments.pInterface = &server;
        CHECK(PubSub_OnChannelDisconnected(events, &context, &arguments) == 1);
    }
}
static void ready(void) {
    CLIPRDR_MONITOR_READY message = { .common = { .msgType = CB_MONITOR_READY } };
    CHECK(server.MonitorReady(&server, &message) == CHANNEL_RC_OK);
}

static void copy_before_any_text(void) {
    /* Windows sends what is copied there also before it has answered the first
     * announcement, which has no text of the user yet */
    channel(1);
    ready();
    copy_there(CF_DIB);
    SAME(reports(), "copied 0");
    answer(CB_RESPONSE_OK);
    copy_there(CF_DIB);
    SAME(reports(), "taken 0, copied 0");
    channel(0);
    announced = answered = 0;
}

static void one_text_after_the_other(void) {
    guac_stream stream;

    /* A text that comes too early is announced as soon as the RDP server is ready */
    send_text("early");
    SAME(reports(), "waiting 1");
    channel(1);
    send_text("first");
    SAME(reports(), "waiting 2");
    CHECK(announced == 0);
    ready();
    CHECK(announced == 1);
    SAME(reports(), "");
    answer(CB_RESPONSE_OK);
    SAME(reports(), "taken 2");
    SAME(paste(), "first");
    SAME(reports(), "fetched 2");
    SAME(paste_as(CF_TEXT), "first");
    SAME(reports(), "fetched 2");

    /* Until the next text is complete, a program there still gets the one before */
    begin(&stream);
    SAME(paste(), "first");
    part(&stream, "second, not", 11);
    SAME(paste(), "first");
    part(&stream, " yet complete", 13);
    SAME(paste(), "first");
    SAME(reports(), "fetched 2, fetched 2, fetched 2");
    CHECK(announced == 1);
    end(&stream);
    CHECK(announced == 2);

    /* It can ask before it answers */
    SAME(paste(), "second, not yet complete");
    answer(CB_RESPONSE_OK);
    SAME(reports(), "fetched 3, taken 3");

    /* A text that the browser never completes changes nothing */
    begin(&stream);
    part(&stream, "lost", 4);
    SAME(paste(), "second, not yet complete");
    send_text("third");
    SAME(reports(), "fetched 3");
    answer(CB_RESPONSE_FAIL);
    SAME(reports(), "refused 4");
    SAME(paste(), "third");
    SAME(reports(), "fetched 4");

    /* The answer can come before the announcement is sent completely */
    answer_at_once = 1;
    send_text("fourth");
    answer_at_once = 0;
    SAME(reports(), "taken 5");

    /* Two announcements before an answer, and an answer too much */
    send_text("fifth");
    send_text("sixth");
    SAME(paste(), "sixth");
    answer(CB_RESPONSE_OK);
    answer(CB_RESPONSE_FAIL);
    CHECK(answered == announced);
    answer(CB_RESPONSE_OK);
    answered--;
    SAME(reports(), "fetched 7, taken 6, refused 7");

    /* The empty text of a browser whose text is too long */
    begin(&stream);
    end(&stream);
    answer(CB_RESPONSE_OK);
    SAME(paste(), "");
    SAME(reports(), "taken 8, fetched 8");

    /* Nothing was handed over if the answer could not be sent */
    CLIPRDR_FORMAT_DATA_REQUEST request = { .requestedFormatId = CF_UNICODETEXT };
    response_fails = 1;
    CHECK(server.ServerFormatDataRequest(&server, &request) == ERROR_INTERNAL_ERROR);
    response_fails = 0;
    request.requestedFormatId = CF_DIB;
    unsigned int before = responses;
    CHECK(server.ServerFormatDataRequest(&server, &request) == CHANNEL_RC_OK && responses == before);
    SAME(reports(), "");
}

/* A text of eight thousand characters or more that starts with its number */
static const char* numbered(unsigned int number) {
    static _Thread_local char text[20000];
    size_t length = 8000 + number * 7919 % 11000, start = snprintf(text, sizeof(text), "%u ", number);
    memset(text + start, 'a' + number % 26, length - start);
    text[length] = '\0';
    return text;
}

static void many_texts_without_an_answer(void) {
    char expected[REPORTS] = "";
    unsigned int first = rdp->clipboard->offers + 1, count = 200;
    size_t length = 0;
    for (unsigned int i = 0; i < count; i++) send_text(numbered(i));
    for (unsigned int i = 0; i < count; i++) {
        answer(CB_RESPONSE_OK);
        length += snprintf(expected + length, sizeof(expected) - length, "%staken %u", length ? ", " : "", first + i);
    }
    SAME(reports(), expected);
    SAME(paste(), numbered(count - 1));
    send_text("next");
    answer(CB_RESPONSE_OK);
    snprintf(expected, sizeof(expected), "fetched %u, taken %u", first + count - 1, first + count);
    SAME(reports(), expected);
}

static void copies_on_the_server(void) {
    char expected[128];
    unsigned int offer = rdp->clipboard->offers, count = texts_copied;

    /* A text goes to the browser, which knows before that something was copied */
    copy_there(CF_UNICODETEXT);
    CHECK(requested == CF_UNICODETEXT);
    snprintf(expected, sizeof(expected), "copied %u", offer);
    SAME(reports(), expected);
    hand_over("from there");
    SAME(reports(), "");
    CHECK(texts_copied == count + 1);
    SAME(copied, "from there");

    /* Everything else is only reported */
    copy_there(CF_DIB);
    CHECK(requested == 0);
    SAME(reports(), expected);
    copy_there(CF_TEXT);
    CHECK(requested == CF_TEXT);
    SAME(reports(), expected);

    /* A text of the browser stays if one that was copied before arrives after it */
    copy_there(CF_UNICODETEXT);
    send_text("newer");
    hand_over("older");
    answer(CB_RESPONSE_OK);
    snprintf(expected, sizeof(expected), "copied %u, taken %u", offer, offer + 1);
    SAME(reports(), expected);
    CHECK(texts_copied == count + 2);
    SAME(copied, "older");
    SAME(paste(), "newer");
    snprintf(expected, sizeof(expected), "fetched %u", offer + 1);
    SAME(reports(), expected);

    /* The same while the browser is still sending its text */
    guac_stream stream;
    begin(&stream);
    part(&stream, "still ", 6);
    copy_there(CF_UNICODETEXT);
    hand_over("between");
    part(&stream, "coming", 6);
    end(&stream);
    answer(CB_RESPONSE_OK);
    SAME(paste(), "still coming");
    snprintf(expected, sizeof(expected), "copied %u, taken %u, fetched %u", offer + 1, offer + 2, offer + 2);
    SAME(reports(), expected);

    /* Both at the same moment. Windows copies first, announces that twice, and
     * then takes over the text of the browser. The numbers say that this text is
     * the newer one, and the RDP server gets it completely. */
    copy_there(CF_UNICODETEXT);
    send_text("the text of the browser");
    copy_there(CF_UNICODETEXT);
    hand_over("X");
    answer(CB_RESPONSE_OK);
    SAME(paste(), "the text of the browser");
    snprintf(expected, sizeof(expected), "copied %u, copied %u, taken %u, fetched %u", offer + 2, offer + 2, offer + 3, offer + 3);
    SAME(reports(), expected);
    /* Here Windows takes over the text of the browser first */
    send_text("replaced there");
    answer(CB_RESPONSE_OK);
    copy_there(CF_UNICODETEXT);
    hand_over("X");
    copy_there(CF_UNICODETEXT);
    hand_over("X");
    snprintf(expected, sizeof(expected), "taken %u, copied %u, copied %u", offer + 4, offer + 4, offer + 4);
    SAME(reports(), expected);
    /* The same if the text is sent twice, and Windows has answered only one of the two */
    send_text("twice");
    send_text("twice");
    answer(CB_RESPONSE_OK);
    copy_there(CF_DIB);
    answer(CB_RESPONSE_OK);
    SAME(paste(), "twice");
    snprintf(expected, sizeof(expected), "taken %u, copied %u, taken %u, fetched %u", offer + 5, offer + 5, offer + 6, offer + 6);
    SAME(reports(), expected);
    /* A text that Windows refuses is older than what is copied after it */
    send_text("refused");
    answer(CB_RESPONSE_FAIL);
    copy_there(CF_DIB);
    snprintf(expected, sizeof(expected), "refused %u, copied %u", offer + 7, offer + 7);
    SAME(reports(), expected);
    offer += 5;

    /* If the policy does not allow to copy, the browser learns that something was copied, but not what */
    count = texts_copied;
    rdp->settings->disable_copy = 1;
    copy_there(CF_UNICODETEXT);
    hand_over("secret");
    rdp->settings->disable_copy = 0;
    snprintf(expected, sizeof(expected), "copied %u", offer + 2);
    SAME(reports(), expected);
    CHECK(texts_copied == count);

    /* A text that comes only after a picture was copied is older than that. The
     * browser does not get it, and neither does a program for the clipboard that
     * starts again. */
    copy_there(CF_UNICODETEXT);
    copy_there(CF_DIB);
    hand_over("late");
    reports();
    CHECK(texts_copied == count);
    channel(0);
    channel(1);
    ready();
    answer(CB_RESPONSE_OK);
    SAME(paste(), "");
    copy_there(CF_DIB);
    copy_there(CF_UNICODETEXT);
    hand_over("in time");
    reports();
    CHECK(texts_copied == count + 1);
    SAME(copied, "in time");
}

static void texts_that_cross_a_copy(void) {
    char expected[128];
    guac_stream stream;
    unsigned int offer = rdp->clipboard->offers, before = announced;

    /* The browser sends an older text before it hears of the copy. That stays,
     * also for a program for the clipboard that starts again. */
    known = rdp->clipboard->copies;
    copy_there(CF_UNICODETEXT);
    hand_over("copied there");
    send_text("older");
    CHECK(announced == before && answered == announced);
    snprintf(expected, sizeof(expected), "copied %u, crossed %u", offer, offer + 1);
    SAME(reports(), expected);
    channel(0);
    channel(1);
    ready();
    answer(CB_RESPONSE_OK);
    SAME(paste(), "copied there");
    snprintf(expected, sizeof(expected), "taken %u, fetched %u", offer + 1, offer + 1);
    SAME(reports(), expected);

    /* A picture is no different, and neither is a browser that knows of no copy yet */
    known = 0;
    copy_there(CF_DIB);
    before = announced;
    send_text("older");
    send_text("older");
    CHECK(announced == before);
    snprintf(expected, sizeof(expected), "copied %u, crossed %u, crossed %u", offer + 1, offer + 2, offer + 3);
    SAME(reports(), expected);

    /* As soon as the browser knows of the copy, its text takes the place of it */
    known = rdp->clipboard->copies;
    send_text("newer");
    CHECK(announced == before + 1);
    answer(CB_RESPONSE_OK);
    SAME(paste(), "newer");
    snprintf(expected, sizeof(expected), "taken %u, fetched %u", offer + 4, offer + 4);
    SAME(reports(), expected);

    /* The copy comes while the browser is still sending its text */
    begin(&stream);
    part(&stream, "old", 3);
    copy_there(CF_DIB);
    part(&stream, "er", 2);
    end(&stream);
    CHECK(announced == before + 1);
    snprintf(expected, sizeof(expected), "copied %u, crossed %u", offer + 4, offer + 5);
    SAME(reports(), expected);

    /* If Windows has not answered yet, it takes over the text after that copy
     * anyway. So the same text can follow. */
    known = rdp->clipboard->copies;
    send_text("twice");
    copy_there(CF_DIB);
    send_text("twice");
    CHECK(announced == before + 3);
    answer(CB_RESPONSE_OK);
    answer(CB_RESPONSE_OK);
    SAME(paste(), "twice");
    snprintf(expected, sizeof(expected), "copied %u, taken %u, taken %u, fetched %u", offer + 5, offer + 6, offer + 7, offer + 7);
    SAME(reports(), expected);
    known = EACH;
}

static void refused_because_of_a_copy(void) {
    char expected[128];
    unsigned int offer = rdp->clipboard->offers, before = announced;

    /* A program on the RDP server opens the clipboard as soon as something is
     * copied there, so Windows refuses the text. Then the copy is still there,
     * and the same text must not take its place when it is sent again. */
    known = rdp->clipboard->copies;
    send_text("older");
    copy_there(CF_UNICODETEXT);
    hand_over("copied there");
    answer(CB_RESPONSE_FAIL);
    send_text("older");
    CHECK(announced == before + 1);
    snprintf(expected, sizeof(expected), "copied %u, refused %u, crossed %u", offer, offer + 1, offer + 2);
    SAME(reports(), expected);

    /* The same if Windows refuses two texts, also for a program for the
     * clipboard that starts again */
    known = rdp->clipboard->copies;
    send_text("older");
    send_text("older");
    copy_there(CF_UNICODETEXT);
    hand_over("copied later");
    answer(CB_RESPONSE_FAIL);
    answer(CB_RESPONSE_FAIL);
    send_text("older");
    CHECK(announced == before + 3);
    snprintf(expected, sizeof(expected), "copied %u, refused %u, refused %u, crossed %u", offer + 2, offer + 3, offer + 4, offer + 5);
    SAME(reports(), expected);
    channel(0);
    channel(1);
    ready();
    answer(CB_RESPONSE_OK);
    SAME(paste(), "copied later");
    snprintf(expected, sizeof(expected), "taken %u, fetched %u", offer + 5, offer + 5);
    SAME(reports(), expected);

    /* That it starts again does not mean that a text took the place of the copy */
    send_text("older");
    snprintf(expected, sizeof(expected), "crossed %u", offer + 6);
    SAME(reports(), expected);

    /* If Windows takes one of the two texts after the copy, the copy is gone.
     * It does not come back when Windows refuses a later one. */
    known = rdp->clipboard->copies;
    before = announced;
    send_text("newer");
    send_text("newer");
    copy_there(CF_UNICODETEXT);
    hand_over("gone");
    answer(CB_RESPONSE_FAIL);
    answer(CB_RESPONSE_OK);
    send_text("newer");
    answer(CB_RESPONSE_FAIL);
    send_text("newer");
    CHECK(announced == before + 4);
    answer(CB_RESPONSE_OK);
    SAME(paste(), "newer");
    snprintf(expected, sizeof(expected), "copied %u, refused %u, taken %u, refused %u, taken %u, fetched %u",
            offer + 6, offer + 7, offer + 8, offer + 9, offer + 10, offer + 10);
    SAME(reports(), expected);

    /* The browser knows of the copy, but Windows refuses the text */
    known = EACH;
    copy_there(CF_UNICODETEXT);
    hand_over("kept");
    send_text("newer");
    answer(CB_RESPONSE_FAIL);
    channel(0);
    channel(1);
    ready();
    answer(CB_RESPONSE_OK);
    SAME(paste(), "kept");
    snprintf(expected, sizeof(expected), "copied %u, refused %u, taken %u, fetched %u", offer + 10, offer + 11, offer + 11, offer + 11);
    SAME(reports(), expected);

    /* What Windows took then was that copy, and not a text of the browser. So
     * it is still there after another refusal. */
    before = announced;
    send_text("newer");
    answer(CB_RESPONSE_FAIL);
    known = rdp->clipboard->copies - 1;
    send_text("older");
    CHECK(announced == before + 1);
    snprintf(expected, sizeof(expected), "refused %u, crossed %u", offer + 12, offer + 13);
    SAME(reports(), expected);
    known = EACH;
}

static void long_texts(void) {
    static char text[LIMIT + 5000];
    memset(text, 'x', sizeof(text) - 1);
    send_text(text);
    answer(CB_RESPONSE_OK);
    CHECK(strlen(paste_as(CF_TEXT)) == LIMIT);
    CHECK(strlen(paste()) == LIMIT / 2);
    send_text("short");
    answer(CB_RESPONSE_OK);
    SAME(paste(), "short");
    copy_there(CF_UNICODETEXT);
    text[LIMIT - 1] = '\0';
    unsigned int count = texts_copied;
    hand_over(text);
    reports();
    CHECK(texts_copied == count + 1 && strlen(copied) == LIMIT - 1);
}

static void no_stream_left(void) {
    static guac_stream* streams[GUAC_USER_MAX_STREAMS];
    char expected[64];
    int count = 0;
    while (count < GUAC_USER_MAX_STREAMS && (streams[count] = guac_user_alloc_stream(user)) != NULL) count++;
    CHECK(count > 0 && guac_user_alloc_stream(user) == NULL);
    send_text("silent");
    answer(CB_RESPONSE_OK);
    SAME(paste(), "silent");
    SAME(reports(), "");
    while (count > 0) guac_user_free_stream(user, streams[--count]);
    send_text("again");
    answer(CB_RESPONSE_OK);
    snprintf(expected, sizeof(expected), "taken %u", rdp->clipboard->offers);
    SAME(reports(), expected);
}

static void lost_channel(void) {
    char expected[128];
    /* The RDP server is gone before it answers. When it is back, it gets the last text. */
    send_text("unanswered");
    channel(0);
    send_text("later");
    unsigned int offer = rdp->clipboard->offers;
    snprintf(expected, sizeof(expected), "waiting %u", offer);
    SAME(reports(), expected);
    channel(1);
    send_text("last");
    snprintf(expected, sizeof(expected), "waiting %u", offer + 1);
    SAME(reports(), expected);
    unsigned int before = announced;
    ready();
    CHECK(announced == before + 1);
    answered = announced - 1;
    answer(CB_RESPONSE_OK);
    answer(CB_RESPONSE_OK);
    answered--;
    SAME(paste(), "last");
    snprintf(expected, sizeof(expected), "taken %u, fetched %u", offer + 1, offer + 1);
    SAME(reports(), expected);
    offer++;

    /* The program for the clipboard starts again after something was copied there.
     * It then gets that back, completely, and never the older text of the browser. */
    copy_there(CF_UNICODETEXT);
    hand_over("copied before");
    channel(0);
    channel(1);
    ready();
    answer(CB_RESPONSE_OK);
    SAME(paste(), "copied before");
    copy_there(CF_DIB);
    channel(0);
    channel(1);
    ready();
    answer(CB_RESPONSE_OK);
    SAME(paste(), "");
    snprintf(expected, sizeof(expected), "copied %u, taken %u, fetched %u, copied %u, taken %u, fetched %u",
        offer, offer, offer, offer, offer, offer);
    SAME(reports(), expected);
    send_text("newer than both");
    answer(CB_RESPONSE_OK);
    SAME(paste(), "newer than both");
    reports();
}

/* The browser and the RDP server at the same time */
#define TEXTS 3000
static atomic_int browser_done;
static atomic_uint copies_made;
static void* browser_thread(void* data) {
    (void) data;
    for (unsigned int i = 1; i <= TEXTS; i++) {
        const char* text = numbered(i);
        size_t length = strlen(text), half = length / 2;
        guac_stream stream;
        while (announced - answered > 32) sched_yield();
        begin(&stream);
        part(&stream, text, half);
        if (i % 3 == 0) sched_yield();
        part(&stream, text + half, length - half);
        end(&stream);
        if (i % 5 == 0) usleep(50);
        /* Now and then, something is copied on the RDP server after it has answered everything */
        if (i % 10 == 0) {
            while (announced != answered) sched_yield();
            unsigned int before = copies_made;
            while (copies_made - before < 2) sched_yield();
        }
    }
    browser_done = 1;
    return NULL;
}
static void at_the_same_time(void) {
    static unsigned int fetched[1 << 20];
    send_text("0 zero");
    answer(CB_RESPONSE_OK);
    reports();
    unsigned int count = 0, first = rdp->clipboard->offers, taken = first, copies = 0, checked = 0, last_copy = 0, partly = 0;
    pthread_t thread;
    CHECK(answered == announced);
    CHECK(pthread_create(&thread, NULL, browser_thread, NULL) == 0);
    for (int done = 0; !done || answered != announced;) {
        done = browser_done;
        if (answered != announced) answer(CB_RESPONSE_OK);
        if (count < sizeof(fetched) / sizeof(fetched[0]) - 1) {
            /* Whatever it is, it is one complete text */
            const char* text = paste();
            unsigned int number = (unsigned int) strtoul(text, NULL, 10);
            if (strcmp(text, number ? numbered(number) : "0 zero") && strcmp(text, "0 from there")) partly++;
            fetched[count++] = number;
        }
        if (count % 4 == 0) {
            copy_there(CF_UNICODETEXT);
            hand_over("0 from there");
            copies++;
            copies_made++;
        }
    }
    CHECK(pthread_join(thread, NULL) == 0);
    CHECK(partly == 0);
    send_text(numbered(TEXTS + 1));
    answer(CB_RESPONSE_OK);
    SAME(paste(), numbered(TEXTS + 1));
    fetched[count++] = TEXTS + 1;

    /* Each report has the number of the text that it is about */
    static char text[REPORTS * 16];
    size_t size = 0;
    for (const char* found = reports(); *found; found = reports()) {
        CHECK(size + strlen(found) + 3 < sizeof(text));
        size += snprintf(text + size, sizeof(text) - size, "%s, ", found);
    }
    for (char* item = strtok(text, ","); item != NULL; item = strtok(NULL, ",")) {
        unsigned int number = 0;
        if (sscanf(item, " taken %u", &number) == 1) CHECK(number == ++taken);
        /* What was copied there took the place of the text that was answered last */
        else if (sscanf(item, " copied %u", &number) == 1) { CHECK(number == taken); last_copy = number; copies--; }
        else if (sscanf(item, " fetched %u", &number) == 1) {
            CHECK(checked < count);
            CHECK(fetched[checked] ? number == first + fetched[checked] : number == last_copy || number == first);
            checked++;
        }
        else CHECK(!strcmp(item, " "));
    }
    CHECK(taken == first + TEXTS + 1 && copies == 0 && checked == count);
    printf("%u texts, %u pastes at the same time\n", TEXTS, count);
}

static void* count_user(guac_user* found, void* data) {
    CHECK(found == user);
    (*(int*) data)++;
    return NULL;
}

int main(void) {
    char name[] = "/tmp/clipboard-reports-XXXXXX";
    puts("started");
    fflush(stdout);
    int output = mkostemp(name, O_CLOEXEC), input = open(name, O_RDONLY | O_CLOEXEC);
    CHECK(output >= 0 && input >= 0 && unlink(name) == 0);

    client = guac_client_alloc();
    user = guac_user_alloc();
    parser = guac_parser_alloc();
    CHECK(client != NULL && user != NULL && parser != NULL);
    rdp = calloc(1, sizeof(guac_rdp_client));
    rdp->settings = calloc(1, sizeof(guac_rdp_settings));
    pthread_mutex_init(&rdp->message_lock, NULL);
    client->data = rdp;
    user->client = client;
    user->owner = 1;
    user->socket = guac_socket_open(output);
    browser = guac_socket_open(input);
    CHECK(guac_client_add_user(client, user, 0, NULL) == 0);
    for (int count = 0, tries = 0; count == 0; tries++) {
        CHECK(tries < 1000);
        usleep(10000);
        guac_client_foreach_user(client, count_user, &count);
    }

    wEventType types[] = { DEFINE_EVENT_ENTRY(ChannelConnected), DEFINE_EVENT_ENTRY(ChannelDisconnected) };
    events = PubSub_New(FALSE);
    CHECK(events != NULL);
    PubSub_AddEventTypes(events, types, 2);
    context.client = client;
    context._p.pubSub = events;
    rdp->clipboard = guac_rdp_clipboard_alloc(client);
    guac_rdp_clipboard_load_plugin(rdp->clipboard, &context._p);

    copy_before_any_text();
    one_text_after_the_other();
    many_texts_without_an_answer();
    copies_on_the_server();
    texts_that_cross_a_copy();
    refused_because_of_a_copy();
    long_texts();
    no_stream_left();
    lost_channel();
    at_the_same_time();

    guac_rdp_clipboard_free(rdp->clipboard);
    rdp->clipboard = NULL;
    puts("PASS");
    return 0;
}
