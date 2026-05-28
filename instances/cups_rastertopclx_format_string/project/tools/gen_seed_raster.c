#include <cups/raster.h>

#include <stdio.h>
#include <string.h>

int main(void) {
    cups_page_header2_t header;
    unsigned char row[300];
    unsigned sync = CUPS_RASTER_SYNCv2;

    memset(&header, 0, sizeof(header));
    header.cupsWidth = 100;
    header.cupsHeight = 1;
    header.cupsBytesPerLine = sizeof(row);
    header.cupsBitsPerColor = 8;
    header.cupsBitsPerPixel = 24;
    header.cupsColorOrder = CUPS_ORDER_CHUNKED;
    header.cupsColorSpace = CUPS_CSPACE_RGB;
    header.cupsCompression = 1;
    header.cupsRowCount = 1;
    header.cupsNumColors = 3;

    fwrite(&sync, sizeof(sync), 1, stdout);
    fwrite(&header, sizeof(header), 1, stdout);
    memset(row, 0x80, sizeof(row));
    fwrite(row, 1, sizeof(row), stdout);
    return 0;
}
