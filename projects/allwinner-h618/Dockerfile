FROM gcr.io/oss-fuzz-base/base-builder

RUN apt-get update && apt-get install -y make autoconf automake libtool

RUN git clone --depth 1 https://github.com/BPI-SINOVOIP/BPI-H618-Android12 $SRC/BPI-H618-Android12

WORKDIR $SRC
COPY build.sh $SRC/
