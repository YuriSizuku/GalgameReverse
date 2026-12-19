iconv_dir() {
    indir=$1
    outdir=$2
    fromcp=$3
    tocp=$4
    echo "iconv_dir $indir ($fromcp) -> $outdir ($tocp)"
    for f in $indir; do
        inname=$(basename "$f")
        echo iconv $inname
        iconv -c -f $fromcp -t $tocp "$f" > "$outdir/$inname"
    done
}

extract_all_dat() {
    indir=$1
    outdir=$2

    mkdir -p $outdir
    if [ -f "$indir/arc/init.dat" ]; then
        python -B ${SRC_DIR}/hibiki_dat.py unpack "$indir/arc/init.dat" -o "$outdir/init"
    fi

    for f in $indir/*.dat ;do
        name=$(basename $f ".dat")
        echo extract $name
        python -B ${SRC_DIR}/hibiki_dat.py unpack "$f" -o "$outdir/$name" --lstpath "$outdir/init/$name.lst"
    done

    for f in $indir/arc/*.dat ;do
        name=$(basename $f ".dat")
        echo extract $name
        python -B ${SRC_DIR}/hibiki_dat.py unpack "$f" -o "$outdir/$name" --lstpath "$outdir/init/$name.lst"
    done
}

init_gamedir() {
    if ! [ -d ${GAME_DIR} ]; then
        echo "## init_gamedir ${GAME_DIR} <- ${GAME_FILE}"
        mkdir -p ${GAME_DIR}
        7z x $GAME_FILE -o${GAME_DIR}
        if [ "$(ls ${GAME_DIR} | wc -w)" -le 1 ]; then 
            _path=${GAME_DIR}/$(ls ${GAME_DIR})
            for file in $(ls $_path); do
                mv -f $_path/$file ${GAME_DIR}
            done
        fi
    fi
}

init_workdir_1origin() {
    echo "## init_workdir 1.origin"
    mkdir -p ${WORK_DIR}/1.origin/
    mkdir -p ${WORK_DIR}/1.origin/arc
    7z e ${GAME_FILE%} */mahoXroba.exe -o${WORK_DIR}/1.origin
    7z e ${GAME_FILE%} */data.dat -o${WORK_DIR}/1.origin
    7z e ${GAME_FILE%} */patch*.dat -o${WORK_DIR}/1.origin
    7z e ${GAME_FILE%} */arc/init.dat -o${WORK_DIR}/1.origin/arc
    7z e ${GAME_FILE%} */arc/image.dat -o${WORK_DIR}/1.origin/arc
}

init_workdir_2pre() {
    echo "## init_workdir 2.pre"
    mkdir -p ${WORK_DIR}/2.pre/arc/{init,image,data,append,patch}
    
    if [ -d ${GAME_DIR} ]; then
        python -B ${SRC_DIR}/hibiki_dat.py nm ${GAME_DIR} -o ${WORK_DIR}/2.pre/names.txt --filter-cjk
    fi

    echo "## extract data.dat, init.dat, image.dat"
    mkdir -p ${WORK_DIR}/2.pre/text_utf8
    python -B ${SRC_DIR}/hibiki_dat.py unpack \
        ${WORK_DIR}/1.origin/arc/init.dat -o ${WORK_DIR}/2.pre/arc/init
    python -B ${SRC_DIR}/hibiki_dat.py unpack \
        ${WORK_DIR}/1.origin/arc/image.dat -o ${WORK_DIR}/2.pre/arc/image \
        --lstpath ${WORK_DIR}/2.pre/arc/init/image.lst
    python -B ${SRC_DIR}/hibiki_dat.py unpack \
        ${WORK_DIR}/1.origin/data.dat -o ${WORK_DIR}/2.pre/arc/data \
        --lstpath ${WORK_DIR}/2.pre/arc/init/data.lst
    iconv_dir "${WORK_DIR}/2.pre/arc/data/*.ks" "${WORK_DIR}/2.pre/text_utf8" CP932 UTF-8
    iconv_dir "${WORK_DIR}/2.pre/arc/data/*.csv" "${WORK_DIR}/2.pre/text_utf8" CP932 UTF-8
    iconv_dir "${WORK_DIR}/2.pre/arc/data/*.txt" "${WORK_DIR}/2.pre/text_utf8" CP932 UTF-8

    echo "## extract append.dat"
    if [ -f ${GAME_DIR}/append0.dat ]; then
        for f in ${GAME_DIR}/append*.dat; do
            python -B ${SRC_DIR}/hibiki_dat.py unpack $f -o ${WORK_DIR}/2.pre/arc/append
        done
        iconv_dir "${WORK_DIR}/2.pre/arc/append/*.ks" "${WORK_DIR}/2.pre/text_utf8" CP932 UTF-8
        iconv_dir "${WORK_DIR}/2.pre/arc/append/*.txt" "${WORK_DIR}/2.pre/text_utf8" CP932 UTF-8
        iconv_dir "${WORK_DIR}/2.pre/arc/append/*.csv" "${WORK_DIR}/2.pre/text_utf8" CP932 UTF-8
    fi

    echo "## extract patch.dat"
    if [ -f ${WORK_DIR}/1.origin/patch0.dat ]; then
        for f in ${WORK_DIR}/1.origin/patch*.dat; do
            python -B ${SRC_DIR}/hibiki_dat.py unpack $f -o ${WORK_DIR}/2.pre/arc/patch
        done
        iconv_dir "${WORK_DIR}/2.pre/arc/patch/*.ks" "${WORK_DIR}/2.pre/text_utf8" CP932 UTF-8
        iconv_dir "${WORK_DIR}/2.pre/arc/patch/*.txt" "${WORK_DIR}/2.pre/text_utf8" CP932 UTF-8
    fi
}

init_workdir_3edit() {
    echo "## init_workdir 3.edit"
    mkdir -p ${WORK_DIR}/3.edit/{ks_ftext,data,image}
    for f in ${WORK_DIR}/2.pre/text_utf8/*.ks; do
        inname=$(basename $f)
        echo extract $inname
        python ${SRC_DIR}/hibiki_ks.py extract "$f" -o "${WORK_DIR}/3.edit/ks_ftext/$inname.txt"
    done    
}

init_workdir() {
    if ! [ -d ${WORK_DIR}/1.origin ]; then
        init_workdir_1origin
    fi

    if ! [ -d ${WORK_DIR}/2.pre ]; then
        init_workdir_2pre
    fi

    if ! [ -d ${WORK_DIR}/3.edit ]; then
        init_workdir_3edit
    fi
}

$*