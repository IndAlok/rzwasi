"""commands whose effect only shows in a prepared session. each scene is a session of its own on one sample.

a line is a call that prints something, `call => question` one whose effect is that the question gets another answer, and
`+ call` only prepares the next ones. files are written into the folder of the session.
"""
from base64 import b64encode
import json
from pathlib import Path
import re
from struct import pack

import documents
import formats
from compare import Answer, Step, accepted, ended, rows, written

SCENES = [
    ('functions.elf', '''
        $say=pi 1 => $
        $*
        $**
        %= 5; %v $?
        %== one two; %v $?
        %== one one; %v $?
        %btw 1 2 3; %v $?
        %btw 1 4 3; %v $?
        %lq hello; %v $?
        fe main; %v $?
        fe nobody; %v $?
        (say; pi 7) => (
        .(say)
        (-say => (
        *entry0
        /r 0x400250
        /dq 01
        /dt 01
        + e io.cache=true
        + wx ebfe @ 0x4002a6
        /aI
        /aIj
        + wx 0f05 @ 0x4002a8
        + aa
    '''),
    ('functions.elf', '''
        + e io.cache=true
        + w one two three @ 0x400330
        /F words 0 5
        /Fj words 0 5
        /Fq words 0 5
        /Ft words 0 5
        + wx 01020304050607080102030405060708 @ 0x400300
        + w ab @ 0x400300
    '''),
    ('functions.elf', '''
        aF @ main => afl
        aas => afl
    '''),
    ('functions.elf', '''
        aIa => afl
    '''),
    ('functions.elf', '''
        aIf @ main => afl
    '''),
    ('functions.elf', '''
        aar => axl
        aaj => afl
    '''),
    ('functions.elf', '''
        + aaa
        + CC one @ entry0
        CC- @ entry0 => CCl
        + CC two @ entry0
        C-* => C
        + Cf 4 dd @ 0x401350
        Cf-* => Cfl
        + Cm 4 @ 0x401350
        + e io.cache=true
        + wx 610000006200000063000000 @ 0x401350
        an @ 0x40021e
        anj @ 0x40021e
        afb-* @ sym.half => afb @ sym.half
        afv- var_ch @ main => afvl @ main
        afvr rdi count int @ sym.choose => afvr @ sym.choose
        afvrj @ sym.choose
        afvr- count @ sym.choose => afvr @ sym.choose
        afvr-* @ main => afvr @ main
        afvsj @ main
        afvsg -0x1c 0x400200 @ main => afvR @ main
        afvss -0x1c 0x400200 @ main => afvW @ main
        afvcs var_1ch ">1" @ main => afvc @ main
        afvc var_1ch @ main
        afvc- var_1ch @ main => afvc @ main
        afvs-* @ main => afvs @ main
    '''),
    ('functions.elf', '''
        + aaa
        + aht pair @ main
        ahts 4
        aoda~nop
        aom mov
        aom 1
        asn exit
        avgcs numbers ">1" => avgc
        avgc numbers
        avgc- numbers => avgc
        avgx greeting
        avgxj greeting
        avgxq greeting
        avgm numbers => avgl
        tfc strlen ms => tfc strlen
        + "td struct pair { int a; int b; }"
        tn-* => tn
        agn one body => agg
        agn two => agg
        agn- two => agg
        ag- => agg
    '''),
    ('functions.elf', '''
        + s main
        aex 4883c001 => ar rax
        aeim => oml
        aeim- => oml
        aezi => aezv
        aefa main
        ara+ => araS
        + ar rax=7
        aras => ar rax
        ara- => araS
    '''),
    ('functions.elf', '''
        b+ 16 => b
        b 256 => b
        e! asm.bytes => e asm.bytes
        ecHi red @ main => ecH
        ecH
        ecH-* => ecH
        eco cga => ec~fname
        ecd => ec~fname
        ecn => ec~fname
        ecp => ec~fname
        e asm.bytes=false; e asm.bytes
        + fs myflags
        fsr other => fsl
        fz one @ main => fzl
        fz-* => fzl
        ft one main => ftl
        ftlj
        ftn one
    '''),
    ('functions.elf', '''
        omn text @ main => oml
        omn- @ main => oml
        omni 1 first => oml
        omni- 1 => oml
        omp 1 => oml
        ompd 1 => oml
        + on malloc://64 0x400200
        ompf 3 => oml
        ompf 4 => oml
        ompb 0 => oml
        omf r-- 1 => oml
        omfg rwx => oml
        omm => oml
        om- 2 => oml
        om-* => oml
        o- 4 => olj
    '''),
    ('functions.elf', '''
%= 1; %% pi 1
%= 1; %+ pi 1
%= -1; %- pi 1
s 0x400260 => s
+ s 0x400280
shu => s
shr => s
+ aei
+ aeim
aeip @ main => ar rip
aesp 3 @ main => ar rip
+ aa
aft @ main => afvl @ main
db @ main => dbl
dblj
dblq
db. @ main
dbl
dbd @ main => dbl
dbe @ main => dbl
dbc "pi 1" @ main => dblj
dbC "pi 1" @ main => dblj
dbn first @ main => dbl
dbn @ main
dbi @ main
dbil
dbid 0 => dbl
dbie 0 => dbl
dbis 0 => dbl
dbite 0 => dbil
dbitd 0 => dbil
dbits 0 => dbil
dbtd @ main => dbl
dbts @ main => dbl
dbic 0 "pi 2" => dblj
dbx 1 @ main => dbx
dbx
dbh
dbw 4 rw @ 0x400300 => dbl
dbs @ main => dbl
+ db @ main
dbi- 0 => dbl
+ db @ main
db- @ main => dbl
+ db @ main
db-* => dbl
drT
drTj
dt+ 2 @ main => dtl
dt @ main
dtl
dtlj
dtlq
dt++ 0x400210 => dtl
dtg
dt- => dtl
de r rw rax => del
del
delj
delt
de-* => del
dkn 9
drpcj
draS
    '''),
    ('functions.elf', '''
+ on malloc://64 0x10000
+ s 0x10000
+ b 16
+ w hello world
wen 4 @ 0x10002 => p8 16
wex 9090 @ 0x10001 => p8 16
wm ff00; wx 11111111 => p8 16
wm-; wx 22222222 => p8 16
woE aes-ecb 000102030405060708090a0b0c0d0e0f => p8 16
woD aes-ecb 000102030405060708090a0b0c0d0e0f => p8 16
+ wx 1f8b08000000000002ffcb48cdc9c957c800910040a62d010b000000
+ b 28
prg
prgv
+ b 8
+ wx 00000000000000000000000000000000000000000000000000000000000000
+ w aGVsbG8=
p6d
+ w {"a":[1,2]}
+ b 11
pj
+ pfn spot x4x4 one two
+ pfn other d4x4 one two
pf- spot => pfn
pfs other
pfw other.one 5 => p8 8
wx 0002400008024000 => pxt
pxt
adt 0x400200 0x400300
+ yz 4
    '''),
    ('functions.elf', '''
+ aa
s main+0x1c; sb => s
+ s 0x400260
s 0x400280; sh- => s
cw 4 p8 => cwl
+ e io.cache=true
wx 9090; cwu => cwl
cwr => cwl
cwx => cwl
%= 1; %% f+ on_other 1 @ 1 => fl~on_
%= 1; %+ f+ on_more 1 @ 2 => fl~on_
/gg 0x400200 0x400254
/ggj 0x400200 0x400254
/g 0x400254 0x40025a
/gj 0x400254 0x40025a
+ aei
+ aeip @ main
ar rip
    '''),
    ('functions.elf', '''
+ aa
ahi 10 @ 0x40022d => ahl
+ eco cga
ec fname red => ec~fname
er asm.bytes; e asm.bytes=false; e asm.bytes
+ e asm.bytes=false; e asm.bytes
Fl
    '''),
    ('functions.elf', '''
+ o malloc://64
r+ 4 @ 0 => r
r- 4 @ 0 => r
wen 4 @ 0 => r
    '''),
    ('classes-stripped', '''
+ aa
avrr => acl
    '''),
    ('classes', '''
+ aaa
+ ac Three
+ ac Two
+ acb Three Two
acbl Three
acb- Three 0 => acbl Three
+ acv Three 0x1000
acvl Three
acv- Three 0 => acvl Three
acn Three Four => acl
    '''),
    ('functions.elf', '''
cat words
mkdir made; cp words made/copied => cat made/copied
+ mkdir made
+ cp words made/copied
ls -q made~copied
ls made/copied
mv made/copied made/moved => ls -q made~moved
rm made/moved => ls -q made~moved
sort lines
uniq lines
+ b 16
cf words @ 0x400300
cfj words @ 0x400300
diff words script.rz
. script.rz => fl~made_by
+ f-made_by_script
.* script.rz
+ e io.cache=true
wff words @ 0x400300 => p8 16 @ 0x400300
wxf bytes.hex @ 0x400300 => p8 16 @ 0x400300
waf code.asm @ 0x400300 => p8 16 @ 0x400300
wu change.patch => p8 16 @ 0x400200
yfa words => y
yf 3 words @ 0 => y
to types.h => ts~made
arpo regs.txt; ar~?
arpg regs.gdb; ar~?
+ k made/one=1
kd values.sdb made => ls -q~values
ko values.sdb again => k again/one
+ aa
Fc made/one.sig => ls -q made~sig
Fd made/one.sig
+ af-*
+ aa
Fs made/one.sig => fl~flirt
Ps made/one.rzdb => ls -q made~rzdb
+ f+ later 1 @ 2
+ f- later
    '''),
    ('functions.elf', '''
ol
o malloc://64 => ol
o+ malloc://32 => ol
on malloc://32 0x10000 => ol
on+ malloc://32 0x20000 => ol
op 4 => ol
opn => ol
opp => ol
opr => ol~malloc
ou 4 => ol
ox 3 4 => ol
o- 4 => ol
    '''),
    ('functions.elf', '''
obl
oba 0x500000 => obl
+ o a64.elf
ob- 1 => obl
obR 0x800000 => iE
ob-* => obl
    '''),
    ('functions.elf', '''
+ o a64.elf
obf words => obl
    '''),
    ('functions.elf', '''
oC 16 => ol
o= 
oon => ol
oonn => ol
oob => ol
    '''),
    ('functions.elf', '''
verq
vernum
    '''),
    ('functions.elf', '''
+ aa
+ aei
+ aeim
aes => ar rip
aeso => ar rip
aess => ar rip
+ aeip @ main
aesou 0x400204 => ar rip
+ aeip @ main
aesu 0x400208 => ar rip
+ aeip @ main
aesue rip,0x400208,-,! => ar rip
+ aeip @ main
aecu 0x400208 => ar rip
+ aezi @ main
aezs => aezv PC
aezse
aezsej
+ aezi @ main
aezsu 0x400208 => aezv PC
    '''),
    ('functions.elf', '''
oo => ol
oo+ => ol
    '''),
    ('functions.elf', '''
+ o malloc://16
o-- => ol
    '''),
    ('functions.elf', '''
+ e io.pcache=true
+ wx 9090 @ main
wcp
+ e io.pcache=false
+ e io.cache=true
+ wx 9090 @ main
wc-* => wc
ywx 4142 => y
yz 4 @ 0x400300 => y
y 4 @ main => y
+ aa
pde 4 @ main
pdeq 4 @ main
pdeQ 4 @ main
+ s main+0x1c
sb => s
+ s 0x400260
sf. => s
+ aei
+ %= -1; %- pi 1
+ %= 1; %% pi 1
    '''),
    ('classes', '''
icQ
icmQ
icc
aaC => acl
+ aa
avra
avrr => acl
avrD 6Animal
pdk
pdkj
    '''),
    ('answer.dex', '''
icQ
icfQ
icmQ
icc
pdk
pdkj
dexs
dexe
    '''),
    ('classes', '''
+ aaa
acvf 0
    '''),
    ('dwarf4', '''
id
idj
idq
aap => afl
    '''),
    ('stripped', '''
aap => afl
aan => afl
    '''),
    ('functions.elf', '''
+ aa
+ e scr.utf8=true
plF @ main
    '''),
    ('functions.elf', '''
%f 5 101
arF st0
/ch md5 7c9b272c4ba6b0f83804d9f0ec917632 16
/chj md5 7c9b272c4ba6b0f83804d9f0ec917632 16
/chq md5 7c9b272c4ba6b0f83804d9f0ec917632 16
/cht md5 7c9b272c4ba6b0f83804d9f0ec917632 16
Cm 16 magic1 @ 0x400220 => Cml
Cm-* => Cml
idpi point.pdb
idpij point.pdb
tk int
tks int Address => tk int
+ %= 1
%% pi 1
+ %= -1
%- pi 1
+ on certificate.der 0x10000
pFx @! 245 @ 0x10000
pFxj @! 245 @ 0x10000
+ on message.der 0x20000
pFp @! 292 @ 0x20000
pFpj @! 292 @ 0x20000
+ on key.der 0x30000
pF8 @! 48 @ 0x30000
pF8j @! 48 @ 0x30000
+ on layout.xml 0x40000
pFA @! 212 @ 0x40000
+ eco ayu
+ ec prompt red
ecoo => ec~prompt
    '''),
    ('functions.elf', '''
idp point.pdb => ts
    '''),
    ('functions.elf', '''
idpj point.pdb => fl~pdb
    '''),
    ('functions.elf', '''
aac => afl
    '''),
    ('debug-pie', '''
aaci => afl
    '''),
    ('functions.elf', '''
+ aa
+ tn sym.choose
aanr => afb @ main
    '''),
    ('functions.elf', '''
+ aa
axfq @ 0x40021e
afvrg rdi 0x400254 @ sym.choose => afvR @ sym.choose
afvrs rdi 0x400254 @ sym.choose => afvW @ sym.choose
+ aei
+ s main
aeb => ar rip
aei => ar rip
+ aeip @ 0x40021e
afa
+ e dbg.funcarg=true
afal
+ Cv arg1 hello
Cvr
Cvrj
Cv- arg1 => Cvr
+ e io.cache=true
+ wv4 0xffffff64 @ 0x400300
+ wv4 0xffffff6a @ 0x400304
+ wv4 0xffffff72 @ 0x400308
+ wv4 0xffffff78 @ 0x40030c
afj 0x400300 4 @ 0x400250 => fl~case.
    '''),
    ('functions.elf', '''
+ s 0x400300
af+ made => afl
afb+ 0x400300 0x400300 4 => afb
+ afb+ 0x400300 0x400310 4
adf
    '''),
    ('functions.elf', '''
+ e io.cache=true
+ wx 1011121300 @ 0x400260
+ e search.in=range
+ e search.from=0x400250
+ e search.to=0x400280
/d 010101
+ cw 4 p8 @ 0x400200
cwl
+ wx 01020304 @ 0x400200
cwu @ 0x400200 => cwlj
+ wx 0400000008000000 @ 0x400200
pxt @! 16 @ 0x400200
pxtj @! 16 @ 0x400200
+ td "struct pair { int first; int second; };"
+ wx 8b4704 @ 0x400200
aht pair.second @ 0x400200 => ahl
aht- @ 0x400200 => ahl
+ pfn pair ii first second
pfa pair @ 0x400200
+ on malloc://64 0x10000
+ w hello @ 0x10000
wc+ 0x10000 0x10010 => wc
    '''),
    ('functions.elf', '''
+ e io.pcache=true
+ on malloc://64 0x10000
+ w hello @ 0x10000
wcp 4
wcpi 4 => wcp 4
    '''),
    ('functions.elf', '''
+ arpo regs.txt
arpc
arpcj
    '''),
    ('functions.elf', '''
+ e io.va=false
+ axd 0x330 @ 0x200
izxQ
    '''),
    ('raw.bin', '''
+ e io.cache=true
wes 2 @ 0 => p8 16 @ 0
    '''),
    ('arm.o', '''
+ e cfg.bigendian=true
CsW 20 @ 0x080000e1 => Csl~0x080000e1
    '''),
    ('parts.elf', '''
/as
/asj
    '''),
    ('answer.class', '''
ics => ts
    '''),
    ('classes', '''
+ aa
avr @ 0x403d80
ica Shape @ 0x10000 => fl~0x00010
    '''),
    ('functions.elf', '''
time pi 1~push
inittime~[0]
ad 4 @ main
adj 4 @ main
arA
ara~?
%$ $$
+ (say a; pi ${a})
..(say 1 2)
&
&j
cp words copy => cat copy
env MADE=1 => env MADE
afco calls.sdb => tcc~made
tos types.sdb => t~made_t
+ e io.cache=true
wr 4 @ main => wc~?
+ e asm.bits=32
e- => e asm.bits
    '''),
    ('functions.elf', '''
+ mkdir inner
cd inner => cat ../words
    '''),
    ('functions.elf', '''
+ f made_flag @ 0x400210
+ Ps made.rzdb
+ f- made_flag
Po made.rzdb => fl~made_flag
    '''),
    ('functions.elf', '''
+ o fat
obs
obs x86_64
    '''),
    ('raw.bin', '''
B 32
Bj 32
    '''),
    ('functions.elf', '''
oom => ol
    '''),
    ('raw.bin', '''
Bt 32
    '''),
    ('parts.elf', '''
+ aa
+ aei
+ aeim
+ aeip @ main
aecs => ar rip
    '''),
    ('functions.elf', '''
+ aa
+ aei
+ aeim
+ aeip @ main
aecc => ar rip
aesuo call => ar rip
    '''),
    ('functions.elf', '''
+ aei
+ aeim
+ aeip @ main
aecue rip,0x40020b,- => ar rip
    '''),
    ('functions.elf', '''
+ aezi
+ ar rip=0x400200
aezsue 0x400208
    '''),
    ('functions.elf', '''
+ aei
+ aeim
+ aeip @ 0x400278
aec => ar rip
    '''),
    ('stopped.core', '''
dr
dr rip
drj
drt
drq
dr=
drR
drRj
dri
drf
drf-
drr
drrj
drA
drAj
drc
drcc
drd
dro
droj
droq
drot
drp
drpj
draj
drab
    '''),
    ('functions.elf', '''
+ dl null
+ arp > reg.txt
drpo reg.txt => drp
drpo regs.txt => drp
drpg gdb.txt
    '''),
    ('functions.elf', '''
+ dl null
+ arp > reg.txt
+ drpo reg.txt
+ dtei @ main
dtel @ main
dte 0
    '''),
    ('functions.elf', '''
dl null => dll~null[1]
dll~gdb[2]
dllq~gdb
dllj~{[2].name}
dkN SIGTERM
dkl
dklq
dklj
dklt
dko 11 skip => dklj
dko 11 continue => dklj
dko 11 reset => dklj
dmi.
dmi.j
dmi.q
dmi.Q
    '''),
    ('functions.elf', '''
+ e io.cache=true
+ mkdir other
dtsf . => px 32 @ 0x401350
dtst other => cat other/session.sdb
    '''),
    ('functions.elf', '''
+ e io.cache=true
+ mkdir other
+ dtsf .
+ dtst other
+ dts-
+ wx 00 @ 0x401352
dtsf other => px 32 @ 0x401350
    '''),
    ('functions.elf', '''
+ aei
+ aeim
+ aeip @ main
ds 1 => ar rip
ds 3 => ar rip
dsuo ucall ujmp cjmp jmp => ar rip
    '''),
    ('functions.elf', '''
+ aei
+ aeim
+ aeip @ main
dsuo mov => ar rip
dsuo jmp ret => ar rip
    '''),
    ('functions.elf', '''
+ db @ main
dbix 0 `p8 4` => dbx
dbte => dbl
dbH @ 0x40020b => dbl
    '''),
    ('parts.elf', '''
+ aa
+ tn exit
dbf => dbl
    '''),
    ('functions.elf', '''
+ on a64.elf 0x10000
+ o a64.elf 0x20000
ob 0 => iI~arch
ob 1 => iI~arch
obo 3 => iI~arch
    '''),
    ('functions.elf', '''
+ o a64.elf 0x20000
obo 3 => iI~machine
oa arm 64 => iI~arch
    '''),
    ('functions.elf', '''
+ aei
+ aeim
+ aeip @ main
+ aets+
+ 4aes
+ db @ main
aecb => ar rip
    '''),
    ('functions.elf', '''
+ e search.in=range
+ e search.from=0
+ e search.to=16
/mb
    '''),
    ('functions.elf', '''
dij
diq
    '''),
    ('functions.elf', '''
.echo f+ made_by_echo 4 @ 0x400308 => fl~made_by
    '''),
    ('functions.elf', '''
+ & pi 1 @ entry0
+ & pi 2 @ entry0
+ && 1
+ && 2
&= 1
&- 1 => &j
&-* => &j
    '''),
    ('functions.elf', '''
+ & f+ made_in_task 4 @ entry0
&& 1 => fl~made_in
    '''),
    ('functions.elf', '''
&t f+ made_later 4 @ entry0; & pi 1; && 2 => fl~made_later
    '''),
    ('functions.elf', '''
+ dt+ 2 @ main
+ dt+ 3 @ main+0x90
dtl=
    '''),
    ('functions.elf', '''
+ o lines
+ o- 3
oon+ => ol
    '''),
    ('functions.elf', '''
+ o lines
+ o- 3
oonn+ => ol
    '''),
    ('functions.elf', '''
?+~{[0]}
?*j~{[0]}
    '''),
    ('functions.elf', '''
+ e basefind.search.start=0x400000
+ e basefind.search.end=0x410000
Bq 64
    '''),
    ('functions.elf', '''
idpx unpacked.cab . => cat unpacked
    '''),
    ('functions.elf', '''
oc a64.elf => ol
    '''),
    ('functions.elf', '''
+ f mine 4 @ 0x10
ooc => fl~mine
    '''),
    ('functions.elf', '''
?* clippy
    '''),
    ('functions.elf', '''
+ aei
+ aeim
+ aeip @ main
+ aets+
+ dtei @ main
dte-* => dtel @ main
    '''),
    ('functions.elf', '''
?+j~?
    '''),
    ('functions.elf', '''
+ e io.cache=true
+ aa
+ wx cc5589e5c3 @ 0x400241
aaT 64 @ 0x400240
+ td "struct pair { int first; int second; }"
+ avga both "struct pair" @ 0x401358
+ wx bf581340008b4704c3 @ sym.half
+ af- @ sym.half
+ af @ sym.half
aat sym.half => pd 3 @ sym.half
    '''),
    ('functions.elf', '''
+ aa
+ af- @ sym.half
+ axd 0x4002a0 @ 0x400232
aad => afl
    '''),
    ('functions.elf', '''
+ o virtual.elf
+ aa
+ afn sym.imp.operator_new @ 0x400200
+ ac Dog
+ acm Dog speak 0x400276 0
+ acm Dog Dog_int 0x400246
+ acv Dog 0x4002f0
avD @ main => pd 1 @ 0x4002c6
avx method.Dog.speak
avxj method.Dog.speak
avxt method.Dog.speak
    '''),
    ('functions.elf', '''
+ o go.elf
aalg => fl~sym.go
    '''),
    ('functions.elf', '''
+ o selector.elf
+ aa
aalos => fl~stub.
aalor => axl
    '''),
    ('tiny', '''
+ o recovered.elf
aalg => fl
aalos => fl~stub
    '''),
    ('tiny', '''
+ o messages.elf
+ aei
+ aeim
+ af @ main
+ ac Greeter
+ acm Greeter method_Greeter_greet 0x400220
avD @ main => CCl
+ avD @ main
avx method_Greeter_greet
avxj method_Greeter_greet
avxt method_Greeter_greet
    '''),
    ('functions.elf', '''
_sj
+ e io.cache=true
/ad/j push;mov
/rj 0x400250
+ wx 1011121300 @ 0x400260
+ e search.in=range
+ e search.from=0x400250
+ e search.to=0x400280
/dj 010101
    '''),
    ('functions.elf', '''
+ aaa
afvxaj @ main
Ff @ main
    '''),
    ('functions.elf', '''
+ mkdir pack
+ mkdir pack/elf
+ mkdir pack/elf/x86
+ mkdir pack/elf/x86/64
+ aa
+ Fc pack/elf/x86/64/made.sig
+ af-*
+ aa
+ e flirt.sigdb.path=pack
Flj
Flt
Fa => fl~flirt
    '''),
    ('classes', '''
+ aaa
avraj
avrj @ 0x403d80
acvfj 0
acvfj 8 Square
    '''),
    ('tiny', '''
+ e dbg.glibc.tcache=true
+ on arena.bin 0x10000
+ omn arena @ 0x10000
+ on heap.bin 0x20000
+ omn [heap] @ 0x20000
+ on thread.bin 0x30000
dmhg
dmhg 0x30020
dmhgl
dmhgj
dmhga
dmhgb
dmhgb 0
dmhgb 9
dmhgb 67
dmhgbj 9
dmhgbg 0
dmhgc @ 0x20370
dmhgd
dmhgd fast
dmhgdj
dmhgf
dmhgf 2
dmhgg
dmhgi 0x30020
dmhgm
dmhgmj
dmhgt
    '''),
    ('answer.class', '''
+ o implementing.class
javaij
javai
    '''),
    ('tiny', '''
ahtsj 4
+ e io.pcache=true
+ wx 90 @ main
wcpj
    '''),
    ('tiny', '''
+ aei
+ aeim
+ aeip @ main
pdej 3
    '''),
    ('tiny', '''
+ on certificate.der 0x500000
+ e search.in=range
+ e search.from=0x500000
+ e search.to=0x5000f5
/cmj x509
/cmt x509
    '''),
    ('tiny', '''
+ o heap.core
oml
dmhg @ 0x1020000
dmhga @ 0x1020000
dmhg 0x1030020 @ 0x1020000
dmhgmj @ 0x1020000
    '''),
    ('functions.elf', '''
/R
/Rj
/Rq
/Rt
/R/ r[ad][xi]
/R/j r[ad][xi]
/R/q r[ad][xi]
/R/t r[ad][xi]
/C
/Cj
/Cq
/Ct
/C/ r[ad][xi]
/C/j r[ad][xi]
/C/q r[ad][xi]
/C/t r[ad][xi]
/J
/Jj
/Jq
/Jt
/J/ r[ad][xi]
/J/j r[ad][xi]
/J/q r[ad][xi]
/J/t r[ad][xi]
    '''),
    ('functions.elf', '''
+ wc-*
/Rk rax=10
+ wc-*
/Rkj rax=10
+ wc-*
/Rkq rax=10
+ wc-*
/Rkt rax=10
+ wc-*
/Rg
+ wc-*
/Rgj
+ wc-*
/Rgl
+ wc-*
/Rs 8
+ wc-*
/Rsj 8
+ wc-*
/Rl 2
+ wc-*
/Rlj 2
    '''),
    ('functions.elf', '''
+ wc-*
/Jk rax=rdi
+ wc-*
/Jkj rax=rdi
+ wc-*
/Jkq rax=rdi
+ wc-*
/Jkt rax=rdi
+ wc-*
/Jg
+ wc-*
/Jgj
+ wc-*
/Jgl
+ wc-*
/Js 0
+ wc-*
/Jsj 0
+ wc-*
/Jl 7
+ wc-*
/Jlj 7
    '''),
    ('functions.elf', '''
+ wc-*
/Ck rsp=rsp-8
+ wc-*
/Ckj rsp=rsp-8
+ wc-*
/Ckq rsp=rsp-8
+ wc-*
/Ckt rsp=rsp-8
+ wc-*
/Cg
+ wc-*
/Cgj
+ wc-*
/Cgl
+ wc-*
/Cs -8
+ wc-*
/Csj -8
+ wc-*
/Cl 2
+ wc-*
/Clj 2
    '''),
    ('tiny', '''
/R
/Rj
/Rq
/Rt
/R/ r[ad][xi]
/R/j r[ad][xi]
/R/q r[ad][xi]
/R/t r[ad][xi]
/C
/Cj
/Cq
/Ct
/C/ r[ad][xi]
/C/j r[ad][xi]
/C/q r[ad][xi]
/C/t r[ad][xi]
/J
/Jj
/Jq
/Jt
/J/ r[ad][xi]
/J/j r[ad][xi]
/J/q r[ad][xi]
/J/t r[ad][xi]
    '''),
    ('functions.elf', '''
+ e io.cache=true
+ /Rq cld
+ wx 90 @ 0x40023d
/R- => /Rq cld
    '''),
    ('functions.elf', '''
+ e io.cache=true
+ /Cq call
+ wx 90 @ 0x401357
/C- => /Cq call
    '''),
    ('functions.elf', '''
+ e io.cache=true
+ /Jq jmp
+ wx 90 @ 0x400255
/J- => /Jq jmp
    '''),
    ('tiny', '''
+ on certificate.der 0x500000
+ e search.in=range
+ e search.from=0x500000
+ e search.to=0x5000f5
/cm x509
/cmq x509
    '''),
    ('functions.elf', '''
+ ar rax=5
+ ar rbx=5
+ ar r8=2
+ e search.in=range
+ e search.from=0x400238
+ e search.to=0x400250
/Rg 0x400238
    '''),
]

SILENT = {
    'Asks or waits for a person at a terminal, and a session has none': 'ks %_ %i %ie %if %ik %im %in %ip %iy CCe Cve afs!',
    'Draws on a full screen and waits for keys, which a session has none of': ' '.join(f'p=={kind}v' for kind in ('', *'0ACFIMSaceijmpsz')) + ' VH VHH dtgi vl vs ?** ?*** ?**e',
    'Gives another answer each time': '%r ecr',
    'Only empties the output buffer': 'flush',
    'Says why a process stopped, and a file has none': 'di',
    'Shows the registers and the stack of a running process': 'pCD',
    'Rizin stores the number of the tab and never reads it': '%0 %1',
    'Asks for statistics of the emulator, which rizin never keeps': 'aek aek-',
    'Only frees the emulator, and the next command that needs one makes it again': 'aei-',
    'Only a shared object adds interrupts, which a browser cannot load': 'aeli aelir',
    'Prints addresses of the memory of the program itself': 'dra',
    'Needs registers that can be written, and only a running process has them': 'dra+ dra- dra0 dras draw',
    'The registers have no comments': 'drpc',
    'The x86 registers of a memory dump hold no fpu state': 'drF',
    'Shows and sets the breakpoints of the processor, and a browser has none': 'drx drx-',
    'Reads the heap of jemalloc in a running program, and a file has none': 'dmhjei',
    'Writes its steps to the error output': 'dtei',
    'Rizin sets the tag and gives it to no trace': 'dtt',
    'Only frees the trace session': 'dts-',
    'Lists the memory of a running process, and a file has none': 'dtsm',
    'Needs the address of a module, and only a running process has loaded one': 'dbm',
    'Works on microsoft windows only': 'dW dWi dmhw dmhwb dmhwbf dmhwbj dmhwbt dmhwj dmhwt',
    'Works on what was typed at the prompt of rizin, and a session has none': '... H H+ H-',
    'Types keys into questions and full screen views, and a session has none': '<',
    'Prints the last output again, which is a mark of the comparison in native': '_',
    'Stops a task that runs, and each one has ended before the next command': '&b',
    'Ends the session, which closes the program': 'exit q q! q!! qnn qny qyn qyy',
    'Only waits': 'sleep',
    'Shows the time': 'date pt.',
    'Picks a picture or a saying by chance': 'clippy fortune',
    'Names the system that the engine was built for': 'ver verj',
    'Names the system and the folder, which are others in a browser': 'pwd uname',
}


def silent(name):
    return next((reason for reason, names in SILENT.items() if name in names.split()), None)


def named(line, records):
    """the command of a call. an argument can follow without a space."""
    word = line.lstrip('"').split(' ')[0]
    if f'{word} ' in records:
        return f'{word} '
    return next((word[:end] for end in range(len(word), 0, -1) if word[:end] in records), word)


def parsed(text):
    """(call, question or None, whether it only prepares) for each line."""
    for line in filter(None, map(str.strip, text.split('\n'))):
        prepares = line.startswith('+ ')
        call, _, question = line[2 * prepares:].partition(' => ')
        yield call, question or None, prepares


def files(samples):
    # one checkpoint of a trace session: rip and rsp at main, the numbers in memory, and what the first step changed.
    registers = bytes(64) + pack('<Q', 0x400200) + bytes(88)
    checkpoint = {'registers': [dict(arena=0, bytes=b64encode(registers).decode(), size=len(registers)),
                                *(dict(arena=arena, bytes='AA==', size=0) for arena in range(1, 13))],
                  'snaps': [{'name': 'numbers', 'addr': 0x401350, 'addr_end': 0x401370, 'size': 32, 'data': b64encode(bytes(range(32))).decode(),
                             'perm': 6, 'user': 0, 'shared': False}]}
    arena, heap, thread = documents.heap()
    dump, library = documents.heap_dump()
    return {
        'a64.elf': (samples / 'a64.o').read_bytes(),
        'arena.bin': arena,
        'bytes.hex': b'0102 0304\n',
        'change.patch': b'- 0x00400200 5548\n+ 0x00400200 9090\n',
        'calls.sdb': documents.sdb(**{'made': 'cc', 'cc.made.arg0': 'rdi', 'cc.made.ret': 'rax'}),
        'certificate.der': documents.certificate(),
        'checkpoints.sdb': documents.sdb(**{'0x0': json.dumps(checkpoint)}),
        'code.asm': b'nop\nnop\n',
        'go.elf': formats.go_elf(),
        'fat': documents.fat(*((samples / name).read_bytes() for name in ('machintel.o', 'mac.o'))),
        'heap.bin': heap,
        'heap.core': dump,
        'implementing.class': documents.implementing(),
        'key.der': documents.key(),
        'layout.xml': documents.layout(),
        'libc-2.31.so': library,
        'lines': b'two\none\none\n',
        'memory.sdb': documents.sdb(**{'0x401350': '[{"cnum":0,"data":0},{"cnum":1,"data":65}]'}),
        'message.der': documents.message(),
        'messages.elf': documents.messages(),
        'point.pdb': documents.symbols(),
        'recovered.elf': documents.recovered(),
        'registers.sdb': documents.sdb(**{'0x80': '[{"cnum":0,"data":4194816},{"cnum":1,"data":4194817}]'}),
        'regs.txt': b'# made here\n=PC\tpc\n=SP\tsp\ngpr\tpc\t.64\t0\t0\ngpr\tsp\t.64\t8\t0\n',
        'selector.elf': formats.selector_elf(),
        'script.rz': b'f+ made_by_script 4 @ 0x400304\npi 1 @ entry0\n',
        'session.sdb': documents.sdb(maxcnum='1'),
        'thread.bin': thread,
        'types.h': b'struct made { int first; };\n',
        'types.sdb': documents.sdb(**{'made_t': 'type', 'type.made_t': 'd', 'type.made_t.size': '32', 'type.made_t.typeclass': 'Integral'}),
        'unpacked.cab': documents.cabinet('unpacked', b'one line\n' * 9),
        'virtual.elf': formats.virtual_elf(),
        'words': b'one two three four',
        'gdb.txt': b' Name         Nr  Rel Offset    Size  Type            Groups\n rax           0    0      0       8 int64_t         general,all,save,restore\n rip          16    1      8       8 code_ptr        general,all,save,restore\n',
    }


# they free what a captured command never had, so the release ends in its driver. its program prints directly and answers.
DIRECT = {'oc', 'ooc'}

FOUND = 'A search for calls, jumps or gadgets that found some does not fail'


def found(call, reference, answer):
    """whether a search shows the same as the release, which calls it a failure. a sample of a compiler has no recorded answer."""
    return (bool(re.match('/[CJR]', call) and answer) and (reference.status, answer.status) == (2, 0)
            and reference.text == answer.text != b'')


def compare(at, records, engines, sample, recorded):
    """a row for each call: what it prints, and what the question says before and after it. a call that shows nothing raises."""
    lines = [*parsed(SCENES[at][1])]
    commands = [step for call, question, _ in lines for step in ([question, call, question] if question else [call])]

    def fresh():
        folder = Path(engines.folder.name)
        written = files(sample.parent)
        for name, data in written.items():
            (folder / name).write_bytes(data)
        return {name: str(folder / name) for name in written}

    fresh()
    texts = engines.official(sample, commands)
    fresh()
    if any(named(call, records).strip() in DIRECT for call, *_ in lines):
        texts = [Answer(0, text) for _, text in texts]
    else:
        texts = engines.with_status(texts, sample, commands)
    theirs, ours = iter(texts), iter(engines.browser(sample, commands, files=fresh()))
    for call, question, prepares in lines:
        before = question and (next(theirs), next(ours, None))
        answer = next(theirs), next(ours, None)
        after = question and (next(theirs), next(ours, None))
        if not prepares and not (before[0].text != after[0].text if question else answer[0].text.strip()):
            raise ValueError(f'{call!r} in scene {at} shows nothing')
        label = f'{call} => {question}' if question else call
        pairs = [ended(*answer), ended(*after)] if question else [ended(*answer)]
        steps = [Step('scene', label, call)] * len(pairs)
        known = {('scene', label): (written([pairs[0][1].text]), FOUND)} if not question and found(call, *answer) else {}
        for row in rows('commands', steps, *zip(*pairs), {**accepted(engines, known), **recorded}):
            if row['status'] == 'different' or not prepares:
                # an empty list can be the effect.
                yield dict(row, command=named(call, records), status='equal' if row['status'] in ('unavailable', 'empty') else row['status'])
