build_1fot() {
    echo "## build_1fot"
    mkdir -p ${WORK_DIR}/4.post/fot
    python -B ${SRC_DIR}/hibiki_fot.py make cp936 \
        ${WORK_DIR}/3.edit/default.ttf \
        -o "${WORK_DIR}/4.post/fot/fot-筑紫a丸ゴシック std e"
}

build_2ks() {
    echo "## build_2ks"
    mkdir -p ${WORK_DIR}/4.post/ks
    for f in ${WORK_DIR}/3.edit/ks_ftext/*.txt; do
        name=$(basename $f ".txt")
        echo insert $name
        python -B ${SRC_DIR}/hibiki_ks.py insert $f \
            -r ${WORK_DIR}/2.pre/text_utf8/$name \
            -o ${WORK_DIR}/4.post/ks/$name --fromcp utf8 --tocp utf8 --noruby
    done
}

build_3patch() {
    echo "## build_3patch"
    mkdir -p ${WORK_DIR}/4.post/patch
    mkdir -p ${WORK_DIR}/4.post/append

    # init patch dir
    rm -rf ${WORK_DIR}/4.post/patch/*
    cp -rf ${WORK_DIR}/2.pre/text_utf8/{*.csv,*.txt,*.ks} ${WORK_DIR}/4.post/patch

    # copy fot
    cp -rf ${WORK_DIR}/4.post/fot/{*.txt,*.png} ${WORK_DIR}/4.post/patch

    # copy text for patch
    cp -rf ${WORK_DIR}/3.edit/data/* ${WORK_DIR}/4.post/patch
    cp -rf ${WORK_DIR}/4.post/ks/*.ks ${WORK_DIR}/4.post/patch
    if [ -f ${WORK_DIR}/3.edit/fix_text.sh ]; then
        pushd ${WORK_DIR}/3.edit
        ./fix_text.sh
        popd
    fi

    # copy text for append
    cp -r ${WORK_DIR}/4.post/ks/{koアペンド_01.ks,koアペンド_02h.ks,koアペンド_03h.ks} ${WORK_DIR}/4.post/append
    cp -r ${WORK_DIR}/4.post/patch/{add_cglist1.csv,title_append.txt} ${WORK_DIR}/4.post/append

    # copy image
    cp -rf ${WORK_DIR}/3.edit/image/* ${WORK_DIR}/4.post/patch
}

build_3dat() {
    echo "## build_3dat"
    mkdir -p ${WORK_DIR}/5.result/override

    echo "## build patch2.dat"
    python -B ${SRC_DIR}/hibiki_dat.py pack \
        ${WORK_DIR}/4.post/patch \
        -o ${WORK_DIR}/5.result/override/patch2.dat
    cp -rf ${WORK_DIR}/3.edit/data/gamesystem.csv ${WORK_DIR}/5.result/gamesystem.csv

    echo "## build append2.dat"
    python -B ${SRC_DIR}/hibiki_dat.py pack \
        ${WORK_DIR}/4.post/append \
        -o ${WORK_DIR}/5.result/override/append2.dat

    echo "## build patch2.dat, append2.dat (dummy)"
    mkdir -p  ${WORK_DIR}/4.post/dummy
    echo "dummy" > ${WORK_DIR}/4.post/dummy/dummy.txt
    python -B ${SRC_DIR}/hibiki_dat.py pack \
        ${WORK_DIR}/4.post/dummy \
        -o ${WORK_DIR}/5.result/patch2.dat
    python -B ${SRC_DIR}/hibiki_dat.py pack \
        ${WORK_DIR}/4.post/dummy \
        -o ${WORK_DIR}/5.result/append2.dat
}

build_4dll() {
    echo "## build_4dll"
    mkdir -p ${WORK_DIR}/4.post
    if [ -z "$CC" ]; then CC=$LLVMMINGW_HOME/bin/i686-w64-mingw32-clang; fi
    make -C ${SRC_DIR}/../ -f hibiki.mk CC=$CC BUILD_DIR=${WORK_DIR}/4.post DEBUG=$DEBUG
    if [ -n "$DEBUG" ]; then
        cp -f ${WORK_DIR}/4.post/hibiki_patch.* ${WORK_DIR}/5.result/
    fi
}

build_4exe() {
    # pip install lief==0.16.7 keystone keystone-engine
    echo "## build_4exe"
    mkdir -p ${WORK_DIR}/5.result/override

    echo "## insert translation text to mahoXroba"
    python -B ${SRC_DIR}/compat/libtext_v0_6_3.py insert -e utf-16le --bytes_padding 0000 \
        ${WORK_DIR}/1.origin/mahoXroba.exe ${WORK_DIR}/3.edit/mahoXroba_utf16.txt \
        -o ${WORK_DIR}/4.post/_mahoXroba.exe

    echo "## inject hibiki_patch.dll to mahoXroba"
    if [ -n "$DEBUG" ]; then
        python -B ${SRC_DIR}/compat/windllin_v0_3_3.py -m codecave2 \
            ${WORK_DIR}/4.post/_mahoXroba.exe  hibiki_patch.dll \
            -o ${WORK_DIR}/5.result/mahoXroba_chs.exe 1>/dev/null
    else
        # use mem to avoid windows definder
        python -B ${SRC_DIR}/compat/windllin_v0_3_3.py -m mem \
            ${WORK_DIR}/4.post/_mahoXroba.exe  ${WORK_DIR}/4.post/hibiki_patch.dll \
            -o ${WORK_DIR}/5.result/mahoXroba_chs.exe 1>/dev/null

    fi

    echo "## generate config file"
    echo "override_file=1" > ${WORK_DIR}/5.result/override/config.ini
    echo "override_font=1" >> ${WORK_DIR}/5.result/override/config.ini
    echo "createfontcharset=134" >> ${WORK_DIR}/5.result/override/config.ini
    echo "enumfontcharset=128" >> ${WORK_DIR}/5.result/override/config.ini
    iconv -f utf-8 -t utf-16le -c ${WORK_DIR}/5.result/override/config.ini > ${WORK_DIR}/5.result/override/config2.ini
    mv -f ${WORK_DIR}/5.result/override/config2.ini ${WORK_DIR}/5.result/override/config.ini

    if [ -n "$DEBUG" ]; then
      echo "## generate debug cmd"
      echo "mahoXroba_chs.exe | tee mahoXroba_chs_log.txt" > ${WORK_DIR}/5.result/mahoXroba_chs_debug.cmd
    fi
}

release_patch() {
    echo "## release_patch"
    RELEASE_DATE=$(date +"%y%m%d")
    RELEASE_NAME="[${RELEASE_DATE}build][${GAME_ID}]${GAME_NAME}_${VERSION}[1CHSPATCH]"
    RELEASE_FILE=${WORK_DIR}/$RELEASE_NAME.7z
    RELEASE_DIR=${WORK_DIR}/5.result
    echo $RELEASE_NAME

    sed "s/Mahoroba -Witches spiritual home-/【绿茶汉化组】魔法×绮舍-Witches spiritual home-$VERSION/g" \
        ${WORK_DIR}/5.result/gamesystem.csv > ${WORK_DIR}/5.result/override/gamesystem.csv
    7z a -mx5 $RELEASE_FILE $RELEASE_DIR
    7z rn $RELEASE_FILE $(basename $RELEASE_DIR) $RELEASE_NAME
}

$*