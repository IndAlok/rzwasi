"""make the samples of the native comparison with gcc, binutils, llvm 19 and the lld that comes with rust."""
from base64 import b85decode
from ctypes import CDLL, c_void_p, c_char_p, c_int, c_uint, byref
from lzma import decompress
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
import argparse
from hashlib import sha256
import json

from formats import WRITTEN, generate as format_fixtures, imports
import programs

TARGETS = [
    ('mac.o', 'AArch64', 'arm64-apple-macosx12.0', 'generic'),
    ('arm.o', 'ARM', 'armv7-linux-gnueabi', 'generic'),
    ('a64.o', 'AArch64', 'aarch64-linux-gnu', 'generic'),
    ('ppc.o', 'PowerPC', 'powerpc-linux-gnu', 'generic'),
    ('rv.o', 'RISCV', 'riscv64-linux-gnu', 'generic-rv64'),
    ('rv32.o', 'RISCV', 'riscv32-linux-gnu', 'generic-rv32'),
    ('mips.o', 'Mips', 'mips-linux-gnu', 'mips32'),
    ('mipsel.o', 'Mips', 'mipsel-linux-gnu', 'mips32'),
    ('armbe.o', 'ARM', 'armebv7-linux-gnueabi', 'generic'),
    ('thumb.o', 'ARM', 'thumbv7m-none-eabi', 'cortex-m3'),
    ('a64be.o', 'AArch64', 'aarch64_be-linux-gnu', 'generic'),
    ('ppc64le.o', 'PowerPC', 'powerpc64le-linux-gnu', 'generic'),
    ('sparc.o', 'Sparc', 'sparc-linux-gnu', 'generic'),
    ('msp430.o', 'MSP430', 'msp430-unknown-elf', 'generic'),
    ('windows.obj', 'X86', 'x86_64-pc-windows-msvc', 'generic'),
    ('win32.obj', 'X86', 'i686-pc-windows-msvc', 'generic'),
    ('machintel.o', 'X86', 'x86_64-apple-macosx12.0', 'generic'),
    ('intel.o', 'X86', 'x86_64-linux-gnu', 'generic'),
    ('i386.o', 'X86', 'i386-linux-gnu', 'generic'),
    ('mac386.o', 'X86', 'i386-apple-macosx10.6', 'generic'),
    ('macarmv7.o', 'ARM', 'armv7-apple-ios7.0', 'generic'),
    ('arm64.obj', 'AArch64', 'aarch64-pc-windows-msvc', 'generic'),
    ('s390x.o', 'SystemZ', 's390x-linux-gnu', 'generic'),
    ('loong64.o', 'LoongArch', 'loongarch64-linux-gnu', 'loongarch64'),
    ('mips64.o', 'Mips', 'mips64-linux-gnuabi64', 'mips64'),
    ('ppc64.o', 'PowerPC', 'powerpc64-linux-gnu', 'generic'),
    ('sparc64.o', 'Sparc', 'sparcv9-linux-gnu', 'generic'),
    ('avr.o', 'AVR', 'avr-unknown-unknown', 'atmega328p'),
    ('hexagon.o', 'Hexagon', 'hexagon-unknown-linux-musl', 'hexagonv60'),
    ('bpf.o', 'BPF', 'bpfel', 'generic'),
    ('m68k.o', 'M68k', 'm68k-linux-gnu', 'generic'),
    ('xtensa.o', 'Xtensa', 'xtensa-unknown-elf', 'generic'),
]
# llvm 19.1.7 made these from the source below. they are kept, because the recorded answers name their addresses. pe64.exe is fixture.c below, by objcopy -O pe-x86-64 and ld -mi386pep -e main of binutils 2.46: older ones forget which symbols are functions.
KEPT = {
    'a64.o': (
        'T>t<81poj4|NsC0{{TOcMTBTQiKg0|rp>7s0;4XCvJ?>i*2v9D+S%}93cJXDL?Qs+SQ2$u1zx_E$%WiIt2=E0d)&s%Nn2zcIHhoL>n_gXJ3TWs9BYCc>yIf>!H)>&S*}|bz{F1J)%;|(pB}@wii6i274@'
        'V`eRz3##^R3MNPfX^7rErR7T;d|Zm!`%pO8I+LI!Gk{)g?mLD$O<xHh5PEy+VS1i#E$-}_hhg>)5fcVG?TyB^`W338K549^cTZt7@9BAyy7Z&Pc@;~xUyaLSC@Gc>o)>Hm;;G35rxf9&sfoI)PjeE2nZK'
        'zTw+j${bi$}w^x8sAz%qYBUW+XitmAu$W7Pl&^)hb_4&v><{03dq}X#TG)n!8RVrUUtM=dc1e9Mod^8d{;f*qW@lTM};$M!yC3hm)k-;+4O#r%f`?w><Rp0mEfI3Q<3LK*wonubAE~m6zFqi3+x?h6<;j'
        '&KFiQkEVv#&fm&>(>k4nVc){rn=Gk3n4Hm+nHFIWkO+0bU$;Qcj2Tx*aEtgYi7TTmsil-m$E6_H4($a$?Y@(6v8;J=2FG64ODQFgT87MZ)RQxyCf5e{aIkeYW*b>Ze@6S<Zo0%OcNC6Yuw9w@=^F>`!dT'
        'Awf%WP(Abh=MEKVSl-iT4mC7Bhyvz?KExM#v;D2;8HBIaH@#Lc~S2Mxh%VT^;?4UGD7^c4?;K57G-9IauhiO}<>j(=2Zt1j@H7I)H`2^?AVX`gCF<%S6R}j0=?Y%wh^NPEZ>~#JBWd^J<g7WZdAp9AlqF'
        'mz7)wc&IF<P2z?_3pQ*Ecp~#!IT^AK4&HiKAy3Dm8F3l^<sq6g'
    ),
    'a64be.o': (
        'T>t<81poj4|NsC0{{TOcMTBTXR8-<?*WoV3d-*2YPDo)JvSL!weck(HBnC!Apo(Vy&(MKME9ylIEOu9*G&R5(HaI~40#f*ybQv)B-KX+61;GB0h{G2zbs^afB7l7lqZ{V%SR}|oZ0rU0q41XwihP%Z_z_'
        'y7FBsG;VTs{H=xPe#=%o*d+sZb3S+M!bV?Q0F@??uu&?QM@{sC(>OE=bLHUI&&qq?-EzJBLsj0dQ^(j!25-U|)N<#)%WpX8EhZ$TC61A&+YQFwaRdZ?0yF%iS2^tYPimR$NRM`ldvgs{MZ3bbudmxU;U!'
        '3k9*e;<574db<Z`7+Ud+kX2M55pTL+mD&(c8+OjP`@YX-B{UDMFx;=3s(6b&fDvL>T?0k-yTtMUtWtMUp_2m6Bm+p3Vv@ZiRlrFRc7B|=HQ3ZG;&qdZgPeB@k*n09iWi8T*>PLRz<t3dz{?_-4kFf=%bm'
        'DCgr-;pIkxbCCArX(pDq6g0D?_EG&mF?5nQ!;5hNjwhYRBq17|8-+I`FEi?}yJaX3iGLh!HcHkw%(EP){0}I%><t%qTfQW+Z-SB+9lo*HzAcUi)THiLN&3(dHAA+OXEX%O-AN1y7iyC~Q9|8$9GDoyt{Q'
        'tmTY>>*?L8KcdoyMoKZtVjf3KNzATc#x)hJH3*u+d53HN1?*T>G9&0ryuNKXIjzw}6Ad?4&4_HX+q$0B!snBYY};mkE%$0kp%jNy$v(mP;xMp=VX|2y+ILPUDSR<D^j_A$BhaP#XQl3UsgFiy{D7sJDhu'
        'FzeY$j?Th5f}Y0ZX^Kyi4*2=ck{I~y2Hgs{XQu(57ys>`@;?'
    ),
    'avr.o': (
        'T>t<81poj4|NsC0{{TOcMTBTO-rlH72EYoh>adsd0l&KfFULqVGOsAOO`%4$yp+YR)n$SHO_di1%!RhdillmgGjN?fM2fIyX_5RDI&CQQ{A!sp@m1pdNPq8F0f!};?q4K0^Qzb2!}b@9>31LnrewCw@D0'
        'UL*Alz$8%v!7+3%8u-vL{dpDGl5xEK|D&qT1S#brwM2GL<Yn$SNs!_KMhB%9Rt4P5)xO(6k?u}5SOPy0dhvlbjRrh44M6o6yA>CVE*T37{tX4AyNTY5-mRSac4)!dS1uw1dtBg58@f$Ti*cyNgrN`9vLL'
        'ROYY>WRK~3&@htPg{{eDuUZVUZcn^jLKLo*`X#mst*s+#vu%+tS$%%T8n?OLyiod(O)l@6eYvz$GK0^IyGVjoyJW_cY-LL3<*g<FUr%bz#F7<+fQ%ehQChwD}IJ)vn%_qRfu?0S7t1Mi`f2Q25+wrbyJl'
        '^sDi?|HXLs=-J1=|vu_01n1YLQ>~V>6`P@b~;8Zs8eh=x|zLLuVX3-s>7;p@8R&@w=`xW`Lc}?{P)Q8w-^Ov<tM>6m?Gu|kvq`@jFi+RE;;}!Y5a64YEwD+h++$pF&AM7dKX;(=Jt}nJjgU%GRLq8zv{K'
        'hY01>5`SgGDJEA?T^x$<eyj#+066@Jp6FdTRcLsGLVl!BXYK<jj1PX6}X<M?>PSmyV754xQ2B_D_F4^k=5=jgCo2T=CHPytxOz_oj<oOn-n)UxOo)f9t#eus&P!GtQWK|JFz&eX*R3)THp_X>1k14t(IN'
        'lUrMJ+zhqnGK0H>9-_%u1V~@8$0)mU3Z<z|0_k|uBBH7425(?|rgSM+q$K?<V6ig$@WICt>O?Y)+jxw{dysloLAP;zO#S`!$FRr'
    ),
    'bpf.o': (
        'T>t<81poj4|NsC0{{TOcMTBTQiKg0|rr!}*0`K05b$ae3Kfxy1dR<%LGhHVmteC0)is_AuqYwfbD7Vz70>-*6pVI%5t`r5hCLUJ)W&yriOPsmyxwK;AbF~BLW7j&)B8cU-{QXlCiYhM_O;OFWYPFN&7|x'
        's3v=MCQOdraJN%THQor@A$7?Q$Le7UEJ28%ed+&0Hv_4TFQkAM#ob$18;?y97;W=shlK5IBk)mu@7h2j>(<Ze}hv01S6^-ZMiGc2IA-&OM>JzEI>)KSWKoM?uMYh!1h>SCJvu&r^$*^ROciW^aaX&?Wls'
        'XMP<J%Y=_kc#fX1MgLI07I~frmt}W&yO?Nv_v77KnKmPjM7qMKnX^_6IdwX`iZFyl++g(B=wt|zU>}C0Xh|y6C8l^{grAewYli<db$UHCT(PxpbOnk?2z6lC^zTeXW7d^(F8xtinpig_kfTW;3mdN(8gs'
        '-vV4N__3dr)B>I;tX-;7kSFpaLR7Bi)Qy#siwjd{mr_X~jt=8J$DftTp6-|h2w6M|vlBlKiE&8wIu5iTe87by6({Y#jGVM6)ueRSBe47r(`%pdlgb9bVz2>TuM=*qZ@LZip4foC^HekQCd9BxkYfv)(Qd'
        '881ba4!0Woa%H8r-dI?lt&ax5go@!lPddA&1fZOhkMl#6gOmJzS}=k$}T&ilJ+j0yliuuvNZ&5P7gSknPlJ=KpbGUfIAch4+ZEs7ze1i@!W8_tlDd'
    ),
    'loong64.o': (
        'T>t<81poj4|NsC0{{TOcMTBTQiKg0|rt0gJ#6<zH=b(cCjrj_APsSv^dS1d9@|M^b<MKWkbo-#63+v7la(zsVh+%wWU197JsmPHxUID#jy#)Ge<6#Ek>Sx+4$~Din#eP+e)7&ljtB_(nFk`&5wvDbTX?9'
        'Wa@q&REBh-4Ueo~GXqXt|RI9XQjf4}_v+xkS$b6?Ccx1Y#xAF=!NDqQh)!;l$p;Z@%j9=yZBi2@Pgm3;utna3N(9~Ke&{*Gx4jX^*<k^Z2RddP~NgtN|=HtC0WVliOy4s7Mnc9n+E%e~v;L3vf_7~7TEH'
        'o`zp^=Bpf*s4wQHz=+C!wdw=AjQssizGk}Xc3~9so($6bbT~g2-{@8W-vKR6-yXUrEl6iQPyZHjVhdPSo+e3?kErRcRQoscb)b#-gt7pqEoW=hvc>QJ<q5M&&pXg)e|@~LCPr)r%6Xo(lP0O7^-MCl=#|'
        'Q(&P_j=yQ=lt;Cn|0qyF=Fd4d}5sATe@p%s)aW~TKZlkQ*^&t5ZJ%j-UeurqxR2^PYgsqG|c%nt02J-L!=^jb+pU}WoVY^~!u{6eBrZoxv7ltO&;(@>T(?xQrg&09CUvpFr<*S1lk?>WY&s2`Kk3GuG2j'
        'W=THYNdL=gX9E<@77>kaA-F#4I+|3)lzH<nUusLk7*V0yl`M>c4%FF|cIjzpD!@vFDnGCBnZr>+K#4*0ZdP7INRiOM*j@@qc;I#qI62#vG1$hC;*Z1<VQAHxRW6JI!ttXHc%O+}ablYSobJywL)p%?nF~'
        '-nWdf$FhmsT2Xn)GR-@f<0qEYn$zzntYRVK3)3+@Zt%T>WQg%wz)ey6I~0i'
    ),
    'm68k.o': (
        'T>t<81poj4|NsC0{{TOcMTBTHiU|rqP*<Q?w!^wNA5zU<78k*OP7q4Empn0f#>D7AHH^YUVfGe)%BVINjjEa^@BHpr;6}cyVBP(x!TXu@WEthFI*P>KRp<}cQpG&5ebWvFK{^=b`JW6^UdC^bM!zL_qaQ'
        'lZEVtuMbAn-W3s2Kn#9x|Gw(%xB_**eZ)l(%mdU%gY$L<a*UY@T@a6$<BE;~&P#{EApAFNxEpGqKBv*O{^MGEBvIy(vse5m!dW113iDJ>^aX1?|^9NH_kKOE~e!vEa5RFKxMo3nvl3p595B!vP{)lWeyI'
        'QbDIRMjp?N5?47$*k0UBMAG#(7tU%bX+_^{A2HrQK^Shx_&)`Iwze(qo3xgRzo?q#_r;#!4xl2-TO+wvnx$omH^7)<N6-gVfMqq8Eiqrfo5k=zIq#FnO|NxHXCZ)b~Bz4%p{+OO9&|~4kdwsdKr@tKvXP'
        'w6}4q%OYN{7l$Z19apy`gLwQ~DQyAU`@ZDCyv4;fbcB3r_B<!Q>GB4oVE!#htNmV;#m=l8#o@nt;C+Q(C^XZ6#e=C9{!m(@15qVZ=GZXT+cbTPP@IVj7gR72)mJ4e=#5LB2@`T2(i}4WJyov42W5N}i{`'
        'oi>8GU|mUN#;vLobDs--XOCk|*83hA=>V+ej;*b+Ief$f1A7*)S#r4ez%XiO0U%aNrlwxAuUxbQ7i3*%E}goAT(h*RV-DEvxPV%L}z{Nhq|)XgbL>@RE}ik%tV<h1%emGAmxXExN7JhY(X{3fd&(u7k2T'
        'p;`|)QaIR~oe4POS<nB%W79V'
    ),
    'mac.o': (
        'T>t<81poj4|NsC0{{UycnXlerI~`9+8yZAQAeT8so~VJFC8%xmGfMiLEqxbg$EvxO?}p#4Qbv}1GN0J)9L(+_ISAvSB~X%7S3oG&F~d<Q5}{JFR^Z+bofFDPv&0|U7$p%~0{*Qdn6JvmpcjI>iAT$@py&'
        'eQJZ)9o7NgpZ<#P2wNV+&YHXpgu3gEx8-8y$8cTga)snPVt)`laVoW?t%h{Uf<2uD$%<ES<u3;(rlFM>wx`<CUhH$xeE+7nOP1ElA`qlGr9=Y(uKGiUpg_r|@_FJRP(IPdI`{vbRcgeG=gCq)1sEgg-=$'
        '<*74J{R$uhMl==o+$^zjdShKaEtJbJT2!$1mk{2@^*6qbJW;Apuei$x?2$cyqQQOrDN^N447U+xiD|h6xc7I=~HEpW4lv=j*(B5bsuy)90h5+b$kFH>kPAjBNx1-_`dIJZ#O}q0(a{f%Y$NhCI>9<i;UM'
        'vVDk+PNh~P^-aU`z+#wzq)9KlLwYtYOJsL#WMrj$A0TVRdf)||CmnB~u2F5$*P9%JKK9LH@$Fz8gxuVgByxIS4oypwS7*S*;nWs;~r)#Mmu8*Fq!gVswZ?rQfKPfpNSn@bm<O~`}pfOgHbRi{m3?~4t@!'
        'q-}c0wRD8i?lK{oipxG}5g{Iiy{wzCUlAauFHD$<Z#v3{}Id+>y=l&$l)%3p+;|x#H;L$Xdj?P-C69BD@}Q?ujDmMwZ&Tu7d<Cwg*qI8@iG1Gk%W4!ct3tJ4peIVhF*zbg4`-1S{QNx7qX0u%-tUrJi@%'
        'b?e9_J@yJ+P;lI&mHSNy?^4<>dYP2+j*LKwlo7e_f##=$iS92YR`QKb<q76$f4)T_TYN@#r`m307yi=?0R'
    ),
    'mac386.o': (
        'T>t<81poj4|NsC0{{Uw`nXleC8C=$%m8#_++NtX*pO54<=5A7E!Y11(V;ZKtOl|$cs^rOX_>lCi7anJec1_C^`XN3Y-%WP8y=}w|MK89KxO==x8&BJV2;>l5=I_i|TS>5ysuIb~!Mz3tq=FHu<MfV4vKK'
        '?iGcmwxY2RrPVQj*y67%qnEN=X0VPY%69h`*_eh)X%Dp;gM)QQ_Z#_Yx(s@APNAy65vb9%=|z01`pYdYs7Ck}WdX6Pj#a9SBr$qv@$Ti{|ecXD)OatejPMh%e5xK%8hL!))g+;DrNUOrk*I7Z}*%I*`HP'
        'FcghEqD{3p)(S+R56#V4`f=Yxz*@QZJ)zjuhlMYK;V)hI@bNH{n{{p_Z;E>RGfz+R43=`S1~zrGSXj8e?5I?I}U&F@59&<u~M9ONrN5RpfWt(H0c{uj>8@6%ABE+Gl(&Z>m?|R$Qx1Rp=-`m)5zLq8h38'
        '$pW#Kb%+7P3uN#KhGgWr9v)o@R&CA<uknP3cj0Y>$M^e5k9>l?OTM~{{Bz5P5%{a;bN_3iRg)YAr`#nSk*HPi>c<8A+gIvAbvqJ-x7Wp6Ts9|Y$$v~QX`vn=$?X8S-ff0LaB%j$7-O8BZF><<Zi2B1uB~'
        '{$3m?$3d9EHQvUg8iVZJxtB2|y21(j<W0YYKqvc;%IC6S7*JwYL~&D>)@%CPaai;N5zTfmmxh^}ctEK1)S>>^xGvG^i1%ahwrNvCp=Y8%kkI|2OI800'
    ),
    'macarmv7.o': (
        'T>t<81poj4|NsC0{{Uw`nXlerJ6z(Bm8#_&oXd+mD<#<pT&g5C$mzQ+N@^B+fK@JVCW>#}Ugq7fyk2-wQ|ldkRY;nj$To>>VI`DZ;oQQeVFu~?*X70Np=;b5OU*mN;HiUiUb#lljJSl5L4MwP0z!72caM'
        '5X2<TRMEMv@+kd+Zyn*kujg`3^Wm?13h?W`qWw%zT?*g)ia(;PEk=S#SmxY2ZmhlfsXfeXwqp@<MykW@`K813b+!BKT4$6Jb(d64qwr(N)iOa%Rs@kXcnX~X^lmCXjJSqKa>gQ0{C@zf|q2AXrO5;;r|k'
        'vCcStIASPq7ir`TFoN4fP&j0T7SEC2O?w+aa`;sFu8q0#1=$*<x#+)@umb!H`_<8+gDA+-C#-y2yCi{dWO604KLZ#I8}_)w}I5wTw>l#b*q(BjD2Uklzp(XK%-uf<Gbcz*Gc$|5`@@`prb2>{rbeoGk>N'
        'nzV8-N4ctiJImmQ4xcB}36qeEof+V8{s?Z#$bfG*;r(a(?b*u+X-|a`6SI83!56kEnkK}T$k=ZEPd1jnf!q@>(9RTm-A46I|4p8ZBkuGL6goB9Sm2V6|O{K{sv*Dd_>9;%xZn>x#|LHp;{QmTVIR'
    ),
    'machintel.o': (
        'T>t<81poj4|NsC0{{UycnXleC867{6T}^@|5=FKe%^j@G3Cbk>)N<mr@pDvD@OKZh4D_C9-L2m#j=<Ot-1+#bVL5)8y*wIW)6*%vKudmqwDnbL-z-Ufk^4Ug!4dA)y{n=_YrsT*u7}`@hr~v~LTv!@l))'
        '~CKD!f69VA$E*s&F+x6kvJ#a2g~l~KBu#_+D_vr>Gfm{)1h=bxuzv&5KHHBRIRzt1@c>vWK53D#kCK#)B&;jUhXYM&V}v?WTY$<ukF9tT0kv_bqX8f3(A0Aip0v*DrL5gjpsjW`u8POy=T$*51NnVWEl5'
        'rO9+S$Ck=I-;`Kr!@Xz1!X8~L-7ybg;T51S1U;qY7mKuOFg`|FyoO*18{NHlS39+e5o%g@tY~3zx&j=AuMP^jn@(<8s5UNh@m*(Ky-zw4Y%As(U_Y<3MuSkW;NT4+cCqDPj);zC1}FpOuH@j_!7uR>utP'
        '2M~TU(TOl8Mn<O^(3uaE^691qX(%zR~z|J877>q+E#Otu+vA>AYYCDY^(ih(E-qi2?0<>}*w)l+Fx!61JZ{wIBXvur(gzr1GtW5yR7n@c-+GkOWw^SQfvycfc7MLPaU}a$CRug*|m&)X8kr-=82b)EhsC'
        'd*1A))y#a6XCmS(=+}f;oaVEG%%6qrc4oa}mnxQAl6M6EcVf^S=9ck2XoHC)yhWiF+G&N7o_6-ZB_S$>}jNK!@_%l<z2T1=P$7rgFWH+`^dz&u1cv>?Lk1_@jDF'
    ),
    'mips64.o': (
        'T>t<81poj4|NsC0{{TOcMTBTXR8-<?*Rsm1lYI4#2kR)HJYP+`dfq~Do}t4^N#(JUo|`=qTU$57IfFA)?H#>5t41gMGsI~|pBA$Y(6;G-UTUA=U~Lv1As2N2mT@Z_kaZ-kY3xWvssys?Vl{*ojg$&Q=jU'
        '^ii~pZk)_FG%t<#wl^R*GsD#oUdJ(FvqxyZn#{_aQ^Anv(A>UA~V*F-hTlRx%tP$^IJDIKiQF_MkL5^r+}G`}*3rhGx<6GP~SxLYK;RwRZsq=wN2<KmfWpSbxpNEXzm6H0P5c@Cb$y}j}OoF2!>zHX~oA'
        '*lkPevRAkvfp$FC$Fkl(7~H957b}8x2X@JNzBXXkapAz?YHMO2?|GSwbVtBgjbGxe!(@>zbx@fs)9HkZl$$6HZCZ5W}@b0t(`qDZf(<1z~VsKu`wg|ZV-njm;T;-vqYA*Y5_S2`w7Hv1kSPHY7&5DeZBs'
        'M3V&*f*0a{?n&#wM$=bRM{s}DCV6Uv?sd?m<e*|oWeCD^YRsPbX%RI|sgO0C<RpQzM=AL`$8{;fZWc^*;al)AQUfO)zw0-Dji!!mW`R84&uT=`iL_D=bRD9J8z#*4?>fn5EKihn>I`^i3f}*`5mWiX6nz'
        'A$prr81kZfnCDG@-1t^rxofg+qq%QVn}MxqEMMeL3KmE~wljm=h*U#3e8V0umXZ6?cxVl!P~4IT`Fh<p9B}0Y3scM_faXsS3rpKh2d>i+XeCc^&}qiG0F3AC}o0kT5Ftcs-S$-5>I|zwJOh25?ulq$Iic'
        '503(p*l?6FQk(Z~f9GJEJ^Z>F@5MB=6tXL$<ND<WVB>Hg44{_?(H|d808w-5L-Zj%w)DA6QXk~ComLqMa|UuM0{w?0K{t~ipFJ#UwMYZMD+ylUd!@~I?&hqwg|{=pldJKV#U7b*f}l52UX%nDf^`jWN)O'
        'v2^3=qG9w&YS7$f*NZd)q*t?;|5Ty(?t^P-$7A0o+hO`ox^oRjhIR2ciLJf%x1`Uz^jCOes52f$>-WX1!e;~CB}BH+=gHkQbSe7=+){M)VC'
    ),
    'msp430.o': (
        'T>t<81poj4|NsC0{{TOcMTBTO<1+<t{3=yFw7^nsUSXz~AfBT3<rbgr(%{?=r>>mfe=dkWDny!fFWBFz(>CjJFgnTdJa49eAjYSpAHp9Yoa4aX0oZ8ISpkye3dNTGDGb*VK-2-p!Xx@0X(?Rt8{F`?xXF'
        'T-adH}@2Yv6`MT_i)q*bVcCq&a;F_(Q=w6OqWKKSQ0JAyF;He%lbHQH>Fk}3oz7;0MI_D*-*yjHi$+p^*Ed|ETmESROHF68*k#M4NDqcKHqY!ak9);*6(7wc=?@pR+R34;i7<gL;g6_cpKPn?T%{}|vbZ'
        'd}iDxzs})1Ip{@r4o~TI_vam{gW84`^28JE=W}#8JdE!49Q9-_&5)@^rd8DddovrnLlTGt5LjpG=<{w;C-^3A-H_iM-ol~(=~q$ti%afsi_O$Ch%1tfdP@CHO*3*g@!$$_UiK+nWN%c=GcIY250N32*7H'
        '(o|`??V|_n1-#>FgWKL1&y$^eFRSmf|yb{M5g^2DT_9S4x)Z{u%^5a90rX$o<xv%iuLIf&_%_;Kb|L{&dc{7H96pR<Io150ihAoibB}cn~T)B{n(_$mkXd0*0Kj_^e=rRtXt0||I-(~YFrUv43az2_m38'
        'm3DB-*}O$+5q-!<R2QQi_PJD_kFvsYn+*I~j44ucw6w)w0dqOWqbc)#I5_RZd@Lh{q0$isMl&88xFe;(ldei2BR__z}wC&>a_G_SY5FHEh0(v~R8$%Hp=-e<<9L+Wk0bc*pu<)m|$6q}Sd3gnbsd;>VB*'
        'JS<WUZHDNyPy4b3fd}opsPZy<n}8x|KeQUM)D;s0RQ^ctQ@SP**+e=Y+YDpRQ-fcj{mC%C6M)uhag5ZL?Gss1YW!YTXFeLX?Euq>WSp@+4o5Zelv=A}bc!CwvjK@x6imvx>LP_3(cW0+&UsnrxNv8O8*T'
        'R^421=J6GZd_?8Nn!?4)tI%_?`~z6eOeYvEPRPp7sF#(0jH7L6hvOgoTLr;2!mrNdxQNn~KjR*ds8VWMj*Zq!kKhFV{K9Ce%8REfIZ`oAW_'
    ),
    'ppc.o': (
        'T>t<81poj4|NsC0{{TOcMTBTHiU|rqP*>axw!^$PmH-rV(=B?E$$~BUM>v{^&}&L40R0yLQCOI0>}mw#F1tq!q4})^_&5LI>fmY(SGKjU>9g$!2&XenXlIER^7{Ht>_(MA9^gI3oLicPVInqhZXrfn*}G'
        'J_!%GO-4{y1VRc?h%bA3HhD|SPu@fTg$dnX?1c}l&&?6iudzHr0n`}m={Dzs-lJj{z+mGqJ>R!<<aVb$it`u~M3iR?X{iWpxii873f;aoVNzNAFb0yu>>wPt}ASo+)`n$Mg2fzoWBAmjl6FMCVB<WeC9n'
        '4{2<9Y|P`6T2k$dM529Ft!4fdKqu;Ku^`0DDig$rpjtl?|2=Ev!x_Wv7+=loCGc-DFx01xW&))S6B^Ma#|f7R8~aQ3HcSNeq2n8EC)mEw=P5aAb=3G1TYm0!*LO<_b{%HBi?m`+Ux?pbHKgpn<Fi`9mW@'
        'G7P>|eh<i6wcQvWo4RxA`JwB<V$0ZG*q5j7^>oAP0JH3*SilSJ5tC~5i>r!0CL2rroqh#+$Li)gwvJ_BkOWo>+#FJ=tnj?3wN~$qZW~2y@7^sk$n2N0f0U@-Kv<1Y>Ktu0n;B!~k-)o%L59+JnubQOaqX'
        'psDJh(%p-SK?JyGPBezulCCSsnHnHes+`r6!H9AozV!N1N2_kR4IDuW#E=JNHn0*Lnsrnd>OxxKE|%Ss@}Jcxp-pbez)BgLK6IhmFQ7579d*mx)r=--*KYubk`u+3ZrH'
    ),
    'ppc64.o': (
        'T>t<81poj4|NsC0{{TOcMTBTXR8-<?*S3HDlheQiDkn_P{{1tD#lT@G2NZ;DqZRsWpF?`zv@FSFuh2O0vV*fGyc6&zEH!kn2fu=Q)^`2f0shJDx>EwS0umfeJf`w=qT7g70#?Z_bKF-{%^o#k!^#Blfph'
        '0XB@(d=ZQ@GnMEp_$%A7AQW^*%qTpx~yiapZz)MB6>o|UlEfrxlqi6sQN{SKrMik#zXV^43pE?Szc|NNaV>j`9yMGnDv{L*c?{*2wuRO~<%DnkX8j8bQ7@=3XX^$YXq4-LNFMCIp7MBJg5p-r+)O^q*FU'
        'fmiN`)FM$<AtF2o}4-Egl-fs>yTxS>GA9M{qgvz^%hz^yT+H3<d}l@CKix3l;7kulhbG<1t7N?&Sd04%#iNYZ=FZA?aj0~+3^hVX)~0^fG>F%_k0VHGk?1~>)gA~$YEdYLJ$VuZdes!6=R+g<h&03s>4q'
        'I10!VWW9x9;-_6HZa}xKC>V-BGmFY=y>&dyK$pV!EkJCUL`-72r%(Uu#^k2WpvZyl%UkZQV;iG!TGzJh98DA#~#pI~jqeYbkRK6d@=IJ+#+*9)Q<xRGGg7)Koj~mxqEc>vhJT{LvX^9o&sH|6bNHFtdZh'
        'Ub{Pyu^2Q6Qa0h_ZoF*vs<0Tz-Em^bDli$ZOg;z@4Iks1(jq>)aQ@NOaw<3?7%676Ik&5E>)kj#lyqwd{aMuPOwYokQ^ETDCO+?cb?-yYah}0CB@L9s6OwGK~a|T^r9cv5L!MrV*!V^}u5#Rrx?qlh0x^'
        'DN&UZ4%f_(p|9Js;6mB|YjybN0(&uwn=zaT#0FlM1ULE{ww1)i=u!+~;`pC85V}vmrXs?267P+lQis%UZx^dH4qW`f+(0s0DZP;)rMr)9)rz<Wh4w2uT8W9x(*Je62LxjkBF)5}F98O3mIRpR{_YwWqW'
    ),
    'ppc64le.o': (
        'T>t<81poj4|NsC0{{TOcMTBTQiKg0|rl2|I7EbpA)@Of!=X77G*g;v@)04>jmEC$YJ*w-0*6U8)O+hG%*}7zwLU%~cpeJ4ET=>V1L`0>1MD=Ou()%ln#adEP=?bAeSXO~5znB$OHF!Z|myUTngJOT^;I_Xd9wLEK'
        'a|Lxl6b(h)5IpJ7l4f#Fca&@`1N)dAJ|k%1$PcW>3gw^mZV|I!`2<$-;Rh5iJ4m1eNa<b`{7PmL_ub7^C={RG!al0=w<7xA#*OZg88{@O#(Oe)Jv`Ax_-K?tF`VZ4w2DE3T|BdhYJf5+g=V(egD_Iu8^b~1%nX=u'
        'z@;dCDJ<@AUa{sJEyFWud#v&zR%g{FZ2QY}x#_z7W$HI{>DL7Kg<BV;a=X9RDZJvs{zeVoA+ww>3<K{4={$mCQm7(WAP&T`a6*OV(^bk#9A%~XjgtM6!xJci1u>@P+}<a&=pHD@Y?H=8sFP`Oj5YSABCA2c6xvyz'
        't5~l-y5CRZUBh>J>y~k62BL=mhw8KRDj?(wdcg1`$@k1old|<P+)^WeEbwK!1~=I2H<1ry$93qbJY{AJ>}w_Rs<C+=$;y3f*LMW^btf5Wx(V$-F4cZdc$<iIEvY!56+keJaG0%imH%xM<el&wa`MRV;xp!@QrjvB'
        'OC_KSqJ_Se$@QFtH{!SYtehavTjkcd{NfLB;{Vo@6%RKUrFHOVxXlO&Lz6C8%|LmbIwQb&2*c3})tp?y>3(W|i(4{w8W$UL!fpIQQt~F94vRb*dVPmuht*;_airGn;j<)pL+~p<3YeBulDeq$|3DEfVi4Y}iih4<'
        'VaOWv3FDSORa<o%u+i_8IuHjaX$t(b74R41g={zD^1%gW(15vcsUisjJeJf1JN2+PF*fz1vxV2~ae<G6Rb5^PbhKp-0yJyx1e_6nIkR}&#~3K^Q&j(}p%v%'
    ),
    'rv.o': (
        'T>t<81poj4|NsC0{{TOcMTBTQiKg0|rrr9~0-{_np!Sk}_X<aO5JFse>$&1mKW~ebbZKlU&J9zQzg~d^(EmAuRpKwX6&U5vy7?U9<_NfZ*^AZWk@C{4`#MwobWIS@&XA+oDp$!ZSpH|0*w(pEr0G7(Nfd'
        'jm#R!&t6sZW<S?v#q!5dWngkx%*{f_%RjVanX?zt*QEt|2Jq~WK-WxIvX#uHqWN|q7vt#pWD=Vs394*`&5_q8FP;951avt90KOXevjV60==6pYwzP52jVgF=#w_5Aqn3v^cEN|*Y`U$#4!T?zwF|3Vh8q'
        'lJv@#=eehLHQ&kODlKJf+(g@HP&`I`6qRERgfZ9)V3oAf`FWUHTii}B}FtX=&QEgle+Pl{qDOL3qmcEj)SNSl%6Ib{t30<TRoy-1e7MHtn$B-JKmq9BaD~HV~!1!)tw4q*vB6f@9u-0iv)vzC@<U9l~G`'
        'h<p$6)l_Kay*@TQtPBp&!b{7fJbDT#@UcjF)M&X?K6QWwKTT=Wp>#LI=oT%?aGZFu2KZC<F`eu}TdL|n;&8<8~gFtn}!?ej5pkTll53^AI*(Wa{7net)Xv<>3FB4<EX88A!_Ogy~6m%6xI_Crn0UWMAUp'
        'yR|Ghh)jDRpZFsL-CBK0AYmYO)`4Fr-*S_WD2b*@1p}gm45C+E<Ptwgt!8_#o;!&H%Hq>!_X~qYVL9laCtlLm3HTXq!~OH!|0vTMCxq{@7{0Hv*r5wh)3OvB-udLsB5rmSZ|@v1g;7cnF9%NE43<i&`e|'
        's?;@aYy(AO(EU29@tRv{+A;DmOr2{BcJ`d_AqYm+SRP$DXbr794?-7Yj`9Pr?WtO_qbrP;M<j!%FP}T@M=<{06#$iG&v@6Fn~@vb#p%3_K^%*0j8)eb@w9ZN`+NnlrVDyoT&>bz8Nn1EA79vst!yIjq@^'
        '$EaZH6d&I}PDv<pQi<?<*IqdBpn!}Z7M-Xze5V+F;og6ts_E>ZqRG5e!WM9{n)ccq4176ShrwUT-_^p!;qZ0{z7R7$Rov;nz&Gb)T1Q$G5!$ld'
    ),
    'rv32.o': (
        'T>t<81poj4|NsC0{{TOcMTBTO-rlH73`4j&mIiW;kDFSFGuNcnt1@j7IwcJR6HtJ{ZJJTiO}p-WV87hB7N$KU7B!wZO<=uzD_m|5L@y%fq9PQ#&u1PnQcrtrwMs$^qkK$YWSAJ%BN^JiY5G_V)FL__qZD'
        'l=0j&-zA5%T)v-t+KWNOYP)0T*`J>ZHx;63Pl&%<5c|FcG)sFY*qH9u4&(P>64H@XwrY)a(RSm@^%tWK-q+q)G?IS!WcgTxgSObPC0w}Q|Fdi=@xbYQM^*GM~1+k0<kTcmXbA)SPdwg|=s|7U73@sPPj9'
        'CAcWJT}97!7c8_CxS23)Mu3*c=05ov#ka}Cy8(o;$8wMV(}9)6nCOST5D98@y;2yg>wzZUEQ|GiSD0Q1=TIq%}W6i!e&Y?M5&Ua(l7%Y{#40e)KCscv}+5oZd{*7t3sVOY4QvOAO<$%^aJdpegIBe*&nG'
        '9Br*sc@L1hx>-npCrgGvZw$7jNS4SH4@e;;&#Pbq3Fv`9lSA1@U{;ND<{$2=m0fI{651QQQh8%+T-~<%+&YwWd^pTkIZ6=N1ju4mTiH9rR^Z|WQ-ls<HJm`Mkk9Zmx{O-i$V+b)di3MwLt<L3=+7T%pcD'
        'I5IPp@696zUcvD<)@kL!TQt(1`p8R@UD+Y-_=v`C%#2{RWY#aKc~EM5!Nu+o<avl9l#KoR{H2SFG_wITw<iqA?T;aYc$QJRCfUeI%AtbEgcYo<A;(8B?K+(*e~1dr}Mc<%p2BHf#)nWnmq$y{mK{446g-'
        'LNa5l*Q)SJr;p{IcWs>};ep>TW<R^fd;TxBXL~nk-?!AIvbTm-U9P~|aC~DWZW?DxD<jg=vhpqZbqmLup)x>NBtM=HKhIr^3tbc1Hnm7){T?u%bv7%va96iFOR!Q-z=AeW(7kw3$1oeS$t*%DO!_4{7+v'
        '|HX(Eo@Bzaj9xocom@Wutiqz{q%b%5rR?G)nrW7y%1`!)Y>&CC1Y%CP'
    ),
    's390x.o': (
        'T>t<81poj4|NsC0{{TOcMTBTXR8-<?*S5#Jlhe4z#O~?NOVsji=dl;7UPV(<LM%KH0~5gpynfLlPmdfGbOmL+r?jS0FxWn?ul!A?3Bv@Z$v%%vP*V%@HB+5<Y1KDZQrN;p`|9Q>`!8=AyIb%>N0EM0Jpc'
        '8foSWDErN5a|>_)k`AAGGN1|fD<$gyeeG&5S~Cd+VH>6k&tuU-js!6At|Hdcr3NxD>Lb@voO;%E}PCLa5jj3s6hs&h(E?>KXy@BMn4>ueYEjOzGIQcfrcgQCmZx{9q6hwKUK$3v8tA1`m&P3O(ajeWa`4'
        'hblO0XOwQ;1|=Yh!?lEEaqh}G6ZkZw2(!F41s-{mtlB8mGTR~__N0^;bu%kKtq)|UUBa=tqdO%lx0SRBz3wGR?8~6=#_7JVS`EQ*Y7+<7B*2^PrnL+_S8f_z>%$hVJdlLNki>0fZvb6A&8MXxh+Q;x|Er'
        'zRPl0U&1C9L*P7X=&o!clM31VvU0`(ENz#3&B5)onBet-!AAw&PSBx8HnmT(g!8R~Qm9CH^$x>{H?T^BWX>h;X7OimxZ7hxnFgXc>J1>D&&wZlx=y*{XLRLr&!O>~po;(&Id8}3K{RC*K#CWQ4k>w%hFR'
        'hZhQ@2l>j;k4v==%<%G@v^#hzhKUm6DV2-?1e+`D#cwDm<5;N*oFpPdhq88Z!;^TB@Ts#v9KjuY<zZw$H~^rMC{~UE>zyU_IXfa|<1z*<oI!Pgt{L@}1_@$jeH?ntD4cFFhD#3k&;6oCmFwjibu4=Q9S)'
        'jp}8d*1XcSA6)xRNL=v7|HKmug(0Q0TbiZs5uiH7d<7(QY(@Q{At?'
    ),
    'sparc.o': (
        'T>t<81poj4|NsC0{{TOcMTBTHiU|rqP*<4qy+hM>Jq_T)c;pRVoY?75>E>ueIikGCASq(&EqztUWpK?Kd~t?UrIdef%Xy3>PO!!VL|{?DNU{%VXn8^AzYW#k=D9C=T-*c`vLA)cfP&?r3fR(Cu!^jqLZs'
        'i6MTCv(Cn_&Bi-QMA7v1Ee+3>c49AE8+l6Bn8zF0*bo&1iNx&aS8v;xy-Q_q61Q__hnz&70c9hT$U6_Tf@<=Bz!Qq27jk9Hdo*78<62x1q)i6`RHB>~7LT#Bf-L#PYHJDL(yATg*5>d=!ga_Dfn*;Q?gm'
        '|gShu8_L>3=8jYaHaO|b_PQP0&owlFZ`XKV%nI72_=KDDy8h$R1<P41ut7KebczotM0E)Q%a9pW6C8c`!U&TKIST(a?bP9kiP>9$D=(mI>rs=^>Abgwg>F=^)<HTAx$mIjC@;n5E@@t0#AvF=vQhGHQ76'
        '&<uK-YG#wWoHxPt4PKHnqrw|y!idvj`<yyw>u+(G6uD6(P4GvYQELx(CM<7kPT$D{-z-zVZPQ&as8BV~pl`J&moSjEj;%r=twF|S2Xm-KoKll-mrMZ203YX0RNe??X1pjP1A_+#jHd<tJI+hh$_|XWGeX'
        ';LTOHKC&<<U<}eFu6)YaGM+BDrMp5UYaWO|b9*f?nhi(I;3H8>`L7CW+b{wQ-1)x-}bMtHJ5*(aq=Ezz#D{wtjagxpO<OmQU@x%nw2~B*0%hn7w<hew5si%Hz2u3LXeF;-XLglG92?'
    ),
    'sparc64.o': (
        'T>t<81poj4|NsC0{{TOcMTBTXR8-<?*SwJ_fhCj4a&C=HM`l8hU?+b;A`wz4e!VQjIYfjvRbyBih@vLw<!0JfJd0rn4seMdZfu_zl8ym6EEtSj)C856)spVt>s^&VJoPbPbt<1~Dj(nL@VlOxMSyRqSkM'
        '<GApq1l;EX=o8?QdJ@RZy)%!Nlpe$0F{dZ1#rBhPer8U-H|n|N?(`-GPw5~C?pnF#q)91BRVb(9r5+si%d&t7cZ<=wasMg+cjAv8Z}NAG6Q)o#Y9AfXi6vhCI>@teNCg1qm1r(q%nM5d3r>65^zFx#wN-'
        'UQGJkIMXFR0_)nB?E%&=;iS)2912g+uEtOJp3j5v+A!XUDK<v7PWe0Ojzs09oT2q%<3UO`zmNC)qXuc5Itv0Efxxu0Cq`{UF6MS17%oL1-DXJ;Xd$)+Z1w~;jWRu52Vej9>|YRVJNX8=9$KL&)1jl0W<~'
        '-nF~kcdE4O%k?4DgpW*B-RhO-z<8Y7DiL6l^i7e2k0OAa#lqQnCPM_cgqq7^k6}eW~>fk>elzb~h_hm;Be=sYUOD{?QaS3QIc9aPxsqS&h_Pt><K?Jil0lsSOG%4DQZ)s)w4Sg=o{V)A(e&vcdX^<cwtq'
        'i~t166L2;{9M{A$$<Qs^9Lk9gy6%NW3Zl1Jw1K!MU1RI=!QlYNX4@hN=&`S2NKAyM3e{P)#vx#K@k%4VP=}p%N6s23wvt&Mrj4u>&*iSPtZ?!KLo1_f=k<ere4N$h}0F+T<jV9ASDo$-u-!@OMi|)ROYz'
        '!ljIgev0PD@IT;<{TNfBvryQW+SOMPim&U_0H&G;zUH6>`2QP-HUI'
    ),
    'xtensa.o': (
        'T>t<81poj4|NsC0{{TOcMTBTO-rlH72OrD>@H`otp#m?+Fu|G@>zQ>^+{+W1l_}yhwPmQ`FsI$13mqo!<!dMIw^?{T$lbpXkhL2!^A09)G)3*E+DF2->GyNY4=1F>W3bL*-S}Mr5uDNfm-HL@q|e}u^S)'
        '@PR+QaOwOrm(RFBon&tycU_8^%^AoZt$as~fSj{SHwnhf2n^MjCtax7M2lUuYV{=9c&^93EMG}T(M_ID$?tEkk{>Jc9EmsIXD0#$L5|K6c3jt|QGJfsq@h^s?;VJy3gkzAg4CZZSjxQ}7nN2ipRSl=%9@'
        'LC>bD?`_)|Bxf4Wd|K8L#};-!!jgzDfCHZID&O$DzV^Jn?VW)%r0huH9JR7_JHU7L=rZ#*kX+G-F!B!wk>}%{a8wX'
    ),
    'pe64.exe': (
        'T>t=p0RR90|NsC0{{SYIj&J}M_v{6`>h%AV0WU=FeCG8D8AJjp|5MG@(G>okVVr^$_6d5dYqafD5S}K=anHp^E6D32MgBqhvssUF1POp|I&5CWR0Z6qClLx<pN~<wy!P{Si9dLFPX!1p;`9o!PCF!6<1i'
        '<d262YnWH6qA%AW^RWI+6Z4UJu6i{&B`{|HXi|KCJ`UU`$d6;$W+lZr<449)gcknV&d1&r)7HlA}b#;P%c96b_{eS6$({#F30zI>50XYL43x&uXu1D{a{Ad}K-Vfl*y-LDr%8wZkTRfeY!gV8jZQ~S@a('
        't=rVEF)a=Xk^Q1`~o>~SONzn3%;%g=l0XT?=)_)<254H#eytCiYkmNI~=_$KczZ<f{UlQc16QbxQ8m>2vw;z^wxXE_BmlFQ_+i&`MLw-SYBi6B^kwh9auOB`3|?;OUI6VSregHXS!poQ7qAtUo<Z83>6J'
        ')MoQfRHQioC?eMF!461Z1{1w=FsQ0XY9&mjJ*%OcpyGY}3bnk-26J9S+Iq8I)FZ-I>0Bg;&TR^mV*XqqFC=g^1*}w}6GQi7;yHD#BCKuYqZRL^4n3?cVgdCcXUREk}F=*hirixbxdx;bl14>A3yMhCEnP'
        '`-4!%3Mo0E8c%XIT^3Oo~w;Z5Zd@+_irF4;DS|tpu-MxD_=|Zfe77G3Pca{Yllf3!YPyvQ>SEu23IG?7h~J`zT$ghWs(iKrgKUv8fsmY#un>g@HrcLz6uZLJBqunpE7RS)52q*CrI^^L28OR*OWpR_sC%'
        '+E{N0Q1CKKSq3+$Yu7vhG^1L^F{fifc8Zs_r7nKD-0t(Zs-0WGEGYjx(Z~|0@}pzLC@{`$HG6$OE!BbfYDlb|z^R;au8jlfV~1qvv3`SAq-75P!|oR!4NC6u1PU(7Mv@G;mUHW1Xng*it=>K@)xPQ*)X!'
        '3EcQ&u{;}1yP4b$Yb)jBx2w?`DtLSkQ8**EEs3rk}90&0y^sWc2%HW?knELZEu`WR6l1X_hkb@XSV7J|}T`+*`U+AX`?KdrER^`m1jMGKKODb+oiep=^$a-sdjz`uqDAJXs^eV1WI)~T3d^p_I>2!1GkZ'
        'l43}ZSNIa<?W0zSl}g9MBh?;fBSzg@B'
    ),
}
# what builds each sample. the written ones need nothing, everything else is made by cc.
MADE_BY = {**dict.fromkeys(WRITTEN, ()), **{name: () if name in KEPT else ('llvm',) for name, *_ in TARGETS}, 'records-pe64.exe': ('binutils',),
           'versions.exe': (), 'pe64.exe': (), 'imports.exe': (), 'pe32.exe': ('llvm', 'binutils'), 'linked.macho': ('llvm', 'lld'), 'arm64.exe': ('llvm', 'lld')}
NAMES = MADE_BY.keys() | programs.NAMES | {
    'debug-pie', 'elf32', 'libexample.so', 'optimized', 'pe64.exe', 'imports.exe', 'stripped', 'tables', 'tiny', 'zero.elf',
    'high.elf', 'dwarf4', 'libmaths.so', 'rebased', 'changed', 'edited', 'edited-stripped',
}

# what the sources say, written down before an engine reads the file. None is not stated, () is a file without names.
CALLED = ('inc', 'total', 'choose', 'main')
MACHINES = {'AArch64': ('arm', 64), 'ARM': ('arm', 32), 'PowerPC': ('ppc', 32), 'RISCV': ('riscv', 64), 'Mips': ('mips', 32), 'Sparc': ('sparc', 32),
            'MSP430': ('msp430', 16), 'X86': ('x86', 64), 'SystemZ': ('sysz', 64), 'LoongArch': ('loongarch', 64), 'AVR': ('avr', 16),
            'Hexagon': ('hexagon', 32), 'BPF': ('bpf', 64), 'M68k': ('m68k', 32), 'Xtensa': ('xtensa', 32)}
# where the triple decides: 'el' and 'le' at its end are little, the names below are big.
OTHER_BITS = {'riscv32': 32, 'mips64': 64, 'powerpc64': 64, 'powerpc64le': 64, 'sparcv9': 64, 'i686': 32, 'i386': 32}
BIG = {'powerpc', 'mips', 'armebv7', 'aarch64_be', 'sparc', 's390x', 'mips64', 'powerpc64', 'sparcv9', 'm68k'}


def machine(arch, triple):
    name, bits = MACHINES[arch]
    first = triple.split('-')[0]
    return name, OTHER_BITS.get(first, bits), 'BE' if first in BIG else 'LE'


INTEL = ('x86', 64, 'LE')
FACTS = {
    **{name: (*machine(arch, triple), None, CALLED if arch == 'Xtensa' else (*CALLED, 'run')) for name, arch, triple, _ in TARGETS},
    'answer.class': ('java', 32, 'BE', None, ('answer',)),
    'fixture.nes': ('6502', 8, 'LE', 0x8000, None),
    'raw.bin': (None, None, None, None, ()),
    'random.bin': (None, None, None, None, ()),
    **dict.fromkeys(('constant.wasm', 'flow.wasm', 'strings.wasm'), ('wasm', 32, 'LE', None, None)),
    'functions.elf': (*INTEL, 0x400200, ('main', 'choose', 'length', 'early', 'half')),
    'parts.elf': (*INTEL, 0x400200, ('main', 'split', 'other', 'exit', 'split.cold')),
    'texts.elf': (*INTEL, 0x400200, ('main',)),
    'overlay.elf': (*INTEL, 0x400200, ('main', 'second')),
    'stopped.core': (*INTEL, None, ()),
    'dos.exe': ('x86', 16, 'LE', None, None),
    'windows16.exe': ('x86', 16, 'LE', None, None),
    'dos.obj': ('x86', 16, 'LE', None, None),
    'answer.bflt': ('m68k', 32, 'BE', 0x40, None),
    'answer.luac': ('luac', None, 'LE', None, None),
    'answer.pyc': ('pyc', None, 'LE', None, ('<module>', '<module>.answer')),
    'answer.dex': ('dalvik', 32, 'LE', None, ('answer',)),
    'answer.bf': ('bf', None, None, 0, None),
    'bios.rom': ('x86', 16, 'LE', 0xffff0, None),
    'c166.bin': ('c166', 16, 'LE', None, None),
    'cube.dol': ('ppc', 32, 'BE', 0x80003100, None),
    'modem.gns1': ('arc', None, 'LE', 0x10000000, None),
    'amiga.hunk': ('m68k', 32, 'BE', None, ('_main', '_answer')),
    'boot.mbn': ('arm', 16, 'LE', 0x8000, None),
    'menuet.app': ('x86', 32, 'LE', 48, None),
    'watch.pebble': ('arm', 16, 'LE', 0x80, None),
    'plan9.out': ('x86', 32, 'LE', None, None),
    'station.psx': ('mips', 32, 'LE', 0x80010000, None),
    'master.sms': ('z80', None, 'LE', None, None),
    'drive.smd': ('m68k', 32, 'BE', 0x200, None),
    'sound.spc': ('spc700', None, 'LE', 0, None),
    'terse.te': ('x86', 32, 'LE', None, None),
    'versions.exe': (*INTEL, 0x140001000, None),
    'records-pe64.exe': (*INTEL, None, None),
    'pe64.exe': (*INTEL, None, None),
    'imports.exe': (*INTEL, None, None),
    'pe32.exe': ('x86', 32, 'LE', None, None),
    'arm64.exe': ('arm', 64, 'LE', None, None),
    'linked.macho': ('arm', 64, 'LE', None, (*CALLED, 'run')),
    'elf32': ('x86', 32, 'LE', None, ('inc', 'main')),
    'tiny': (*INTEL, None, ('inc', 'main')),
    'rebased': (*INTEL, None, ('inc', 'main')),
    'changed': (*INTEL, None, ('inc', 'main')),
    'debug-pie': (*INTEL, None, ('sum', 'other', 'main')),
    'optimized': (*INTEL, None, ('sum', 'other', 'main')),
    'edited': (*INTEL, None, ('extra', 'sum', 'other', 'main')),
    'stripped': (*INTEL, None, ()),
    'edited-stripped': (*INTEL, None, ()),
    'libexample.so': (*INTEL, None, ('greeting', 'square')),
    'libmaths.so': (*INTEL, None, ('area', 'main')),
    'dwarf4': (*INTEL, None, ('area', 'main')),
    'tables': (*INTEL, None, ('main',)),
    'high.elf': (*INTEL, 0xffff800000001000, ('main',)),
    'zero.elf': (*INTEL, 0, ('main',)),
    'classes': (*INTEL, None, ('main',)),
    'classes-stripped': (*INTEL, None, ()),
    'templates': (*INTEL, None, ('main',)),
    'globals': (*INTEL, None, ('main',)),
    'layouts': (*INTEL, None, ('shift', 'dispatch', 'main')),
}
# every source is in this repository. gcc adds its start files to the programs that it links with the c library.
LICENSE = 'LGPL-3.0-only'
STARTED = {'tiny', 'rebased', 'changed', 'debug-pie', 'optimized', 'edited', 'stripped', 'edited-stripped', 'libexample.so', 'libmaths.so', 'dwarf4',
           'tables', 'classes', 'classes-stripped', 'templates', 'globals', 'layouts'}

# distributions build other defaults into gcc.
PLAIN = ('-fcf-protection=none', '-fno-stack-protector', '-fno-stack-clash-protection', '-U_FORTIFY_SOURCE', '-Wl,-z,lazy')

IR = b"""define i32 @inc(i32 %v) { %t = add i32 %v, 1 ret i32 %t }
define i32 @main() { %t = call i32 @inc(i32 2) ret i32 %t }
@greeting = private unnamed_addr constant [6 x i8] c"hello\\00"
@counter = global i32 7
define i32 @total(ptr %p, i32 %n) {
entry: br label %head
head: %i = phi i32 [ 0, %entry ], [ %j, %body ]
  %s = phi i32 [ 0, %entry ], [ %t, %body ]
  %c = icmp slt i32 %i, %n
  br i1 %c, label %body, label %out
body: %q = getelementptr i32, ptr %p, i32 %i
  %v = load i32, ptr %q
  %t = add i32 %s, %v
  %j = add i32 %i, 1
  br label %head
out: ret i32 %s
}
define i32 @choose(i32 %k) {
  switch i32 %k, label %d [ i32 0, label %a i32 1, label %b i32 2, label %e i32 3, label %f i32 4, label %g ]
a: ret i32 10
b: ret i32 25
e: ret i32 31
f: ret i32 47
g: ret i32 53
d: ret i32 -1
}
define i32 @run() {
  %box = alloca [4 x i32]
  %one = getelementptr [4 x i32], ptr %box, i32 0, i32 1
  store i32 5, ptr %one
  %old = load i32, ptr @counter
  %new = add i32 %old, 1
  store i32 %new, ptr @counter
  %sum = call i32 @total(ptr %box, i32 4)
  %pick = call i32 @choose(i32 %sum)
  %ch = load i8, ptr @greeting
  %w = zext i8 %ch to i32
  %r = add i32 %pick, %w
  ret i32 %r
}
"""
# llvm 19 cannot compile this for xtensa yet, only assemble it.
XTENSA = """
.globl inc
.type inc, @function
.align 4
inc:
  addi a2, a2, 1
  ret
.size inc, .-inc
.globl total
.type total, @function
.align 4
total:
  movi a4, 0
  movi a5, 0
.Lhead:
  bge a5, a3, .Lout
  l32i a6, a2, 0
  add a4, a4, a6
  addi a2, a2, 4
  addi a5, a5, 1
  j .Lhead
.Lout:
  or a2, a4, a4
  ret
.size total, .-total
.globl choose
.type choose, @function
.align 4
choose:
  beqz a2, .La
  movi a3, 1
  beq a2, a3, .Lb
  movi a2, 53
  ret
.La:
  movi a2, 10
  ret
.Lb:
  movi a2, 25
  ret
.size choose, .-choose
.globl main
.type main, @function
.align 4
main:
  addi a1, a1, -32
  s32i a0, a1, 16
  movi a2, 5
  s32i a2, a1, 4
  or a2, a1, a1
  movi a3, 4
  call0 total
  call0 choose
  l32i a0, a1, 16
  addi a1, a1, 32
  ret
.size main, .-main
"""


def objects(dest, targets=TARGETS):
    llvm = CDLL('libLLVM-19.so')
    ptr, string, integer = c_void_p, c_char_p, c_int
    assembly = b''.join(b'module asm "%s"\n' % line.encode() for line in XTENSA.splitlines())

    def bind(name, result, *args):
        fn = getattr(llvm, 'LLVM' + name)
        fn.restype, fn.argtypes = result, args
        return fn

    context = bind('GetGlobalContext', ptr)()
    buffer = bind('CreateMemoryBufferWithMemoryRangeCopy', ptr, string, ptr, string)
    parse = bind('ParseIRInContext', integer, ptr, ptr, ptr, ptr)
    lookup = bind('GetTargetFromTriple', integer, string, ptr, ptr)
    create = bind('CreateTargetMachine', ptr, ptr, string, string, string, integer, integer, integer)
    emit = bind('TargetMachineEmitToFile', integer, ptr, ptr, string, integer, ptr)
    layout = lambda machine: bind('CopyStringRepOfTargetData', string, ptr)(bind('CreateTargetDataLayout', ptr, ptr)(machine))
    for name, arch, triple, cpu in targets:
        for suffix in ('TargetInfo', 'Target', 'TargetMC', 'AsmPrinter', 'AsmParser')[:5 if arch == 'Xtensa' else 4]:
            bind('Initialize' + arch + suffix, None)()
        module, target, error = ptr(), ptr(), string()
        if lookup(triple.encode(), byref(target), byref(error)):
            raise RuntimeError(error.value)
        # the avr backend runs out of registers without optimisation.
        machine = create(target, triple.encode(), cpu.encode(), b'', int(arch == 'AVR'), 0, 0)
        if not machine:
            raise RuntimeError(triple)
        source = b'target datalayout = "%s"\n' % layout(machine) + (assembly if arch == 'Xtensa' else IR)
        if parse(context, buffer(source, len(source), b'fixture'), byref(module), byref(error)):
            raise RuntimeError(error.value)
        bind('SetTarget', None, ptr, string)(module, triple.encode())
        if emit(machine, module, str(dest / name).encode(), 1, byref(error)):
            raise RuntimeError(error.value)
        bind('DisposeTargetMachine', None, ptr)(machine)
        bind('DisposeModule', None, ptr)(module)


def rust_lld():
    root = run(['rustc', '--print', 'sysroot'], capture_output=True, text=True, check=True).stdout.strip()
    return Path(root, 'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld')


def generate(dest):
    dest.mkdir(parents=True, exist_ok=True)
    # llvm makes other bytes of a target when another one was not made before it.
    objects(dest)
    for name, text in KEPT.items():
        (dest / name).write_bytes(decompress(b85decode(text)))
    format_fixtures(dest)
    programs.generate(dest)
    run([rust_lld(), '-flavor', 'darwin', '-arch', 'arm64', '-platform_version', 'macos', '12.0', '12.0', '-e', '_main',
         '-undefined', 'dynamic_lookup', '-o', dest / 'linked.macho', dest / 'mac.o'], check=True)
    run([rust_lld(), '-flavor', 'link', '/entry:main', '/subsystem:console', '/nodefaultlib', '/timestamp:0',
         f"/out:{dest / 'arm64.exe'}", dest / 'arm64.obj'], check=True)
    with TemporaryDirectory() as tmp:
        def build(program, *args, source=None):
            run([program, *(PLAIN if program == 'cc' else ()), *args], input=source, cwd=tmp, check=True)
        code = b'int inc(int x){return x+1;} int main(void){return inc(2);}\n'
        build('cc', '-O0', '-no-pie', '-x', 'c', '-', '-o', dest / 'tiny', source=b'static ' + code)
        Path(tmp, 'fixture.c').write_bytes(code)
        build('cc', '-m32', '-ffreestanding', '-fno-pie', '-nostdlib', '-no-pie', '-Wl,-e,main',
              'fixture.c', '-o', dest / 'elf32')
        (dest / 'imports.exe').write_bytes(imports((dest / 'pe64.exe').read_bytes()))
        sample = """#include <stdio.h>
int sum(int n) { return n > 0 ? n + sum(n-1) : 0; }
int other(void) { return 42; }
int main(int n, char **v) {
    int t = 0;
    for (int i = 0; i < n; i++) t += i % 2 ? i : sum(i);
    printf("value %d\\n", t);
    return t;
}
"""
        Path(tmp, 'sample.c').write_text(sample)
        build('cc', '-fPIE', '-pie', '-g', '-O0', '-fdebug-prefix-map=' + tmp + '=/fixture',
              'sample.c', '-o', dest / 'debug-pie')
        build('cc', '-O2', '-fPIE', '-pie', '-g', '-fdebug-prefix-map=' + tmp + '=/fixture',
              'sample.c', '-o', dest / 'optimized')
        build('cc', '-shared', '-fPIC', '-O2', '-Wl,-soname,libexample.so.1', '-x', 'c', '-',
              '-o', dest / 'libexample.so', source='''const char *greeting(void) { return "café, 東京\\0goodbye"; }
              int square(int n) { return n * n; }
              '''.encode())
        build('cc', '-O0', '-fno-pie', '-no-pie', '-x', 'c', '-', '-o', dest / 'tables',
              source=b'''const unsigned short palette[] = {0,1,255,256,65535};
              const char *names[] = {"north", "south", "east", "west"};
              unsigned char pixels[65536];
              int main(int n, char **v) { return names[n%4][0] + palette[n%5] + pixels[n%256]; }
              ''')
        build('strip', '-o', dest / 'stripped', dest / 'debug-pie')
        edited = (sample.replace('int sum(', 'int extra(int n) { return n * 3; }\nint sum(')
                  .replace('sum(i);', 'sum(i), t |= 1;').replace('value %d', 'total %d'))
        Path(tmp, 'sample.c').write_text(edited)
        build('cc', '-fPIE', '-pie', '-g', '-O0', '-fdebug-prefix-map=' + tmp + '=/fixture',
              'sample.c', '-o', dest / 'edited')
        build('strip', '-o', dest / 'edited-stripped', dest / 'edited')
        build('ld', '-mi386pe', '--no-insert-timestamp', '-e', '_main', '-o', dest / 'pe32.exe', dest / 'win32.obj')

        bare_c = b'int main(void) { return 42; }'
        bare_flags = ('-ffreestanding', '-fno-pie', '-O0', '-nostdlib', '-no-pie', '-x', 'c', '-')
        build('cc', '-Wl,--build-id=none,-e,main,-Ttext=0xffff800000001000',
              *bare_flags, '-o', dest / 'high.elf', source=bare_c)
        build('cc', '-Wl,--build-id=none,-e,main,-N,-Ttext=0',
              *bare_flags, '-o', dest / 'zero.elf', source=bare_c)
        Path(tmp, 'shapes.c').write_text('''enum shape { dot = 3, line = 5 };
struct point { int x, y; enum shape shape; };
typedef struct point Point;
static Point origin = {1, 2, dot};
int area(Point *a) { return a->x * a->y; }
int main(void) { return area(&origin); }
''')
        debug_flags = ('-O0', '-fdebug-prefix-map=' + tmp + '=/fixture')
        build('cc', '-no-pie', '-gdwarf-4', *debug_flags, 'shapes.c', '-o', dest / 'dwarf4')
        build('cc', '-fPIC', '-shared', '-gdwarf-5', '-Wl,-soname,libmaths.so.1',
              *debug_flags, 'shapes.c', '-o', dest / 'libmaths.so')
        build('cc', '-O0', '-no-pie', '-Wl,-Ttext-segment=0x600000', '-x', 'c', '-', '-o', dest / 'rebased',
              source=b'static ' + code)
        build('cc', '-O0', '-no-pie', '-x', 'c', '-', '-o', dest / 'changed',
              source=b'static int inc(int x){return x+2;} int main(void){return inc(3);}')
    if {p.name for p in dest.iterdir() if p.is_file()} != NAMES:
        raise ValueError('Use a dedicated fixture directory containing only generated samples.')


def tools():
    """what the samples depend on. other versions, or a compiler with other defaults, make other bytes."""
    first = lambda *command: run(command, capture_output=True, text=True, check=True).stdout.splitlines()[0]
    number = [c_uint() for _ in range(3)]
    CDLL('libLLVM-19.so').LLVMGetVersion(*map(byref, number))
    with TemporaryDirectory() as folder:
        run(['cc', '-x', 'c', '-', '-o', 'probe'], input=b'#include <stdio.h>\nint main(void){char s[9];return !fgets(s, 9, stdin);}',
            cwd=folder, check=True)
        probe = sha256(Path(folder, 'probe').read_bytes()).hexdigest()
    return dict(cc=f"{first('cc', '--version')}, a small program is {probe}", binutils=first('ld', '--version'),
                llvm='.'.join(str(part.value) for part in number), lld=first(rust_lld(), '-flavor', 'gnu', '--version'))


def write_manifest(dest, path):
    triples = {name: target for name, _, target, _ in TARGETS}
    fixtures = []
    for name in sorted(NAMES):
        data = (dest / name).read_bytes()
        record = dict(name=name, bytes=len(data), sha256=sha256(data).hexdigest(), madeBy=MADE_BY.get(name, ('cc', 'binutils')))
        arch, bits, endian, entry, functions = FACTS[name]
        record.update(source='formats.py' if name in (*WRITTEN, 'records-pe64.exe') else 'programs.py' if name in programs.NAMES else 'fixtures.py',
                      license=LICENSE + (' and the start files of gcc and glibc' if name in STARTED else ''),
                      facts=dict(arch=arch, bits=bits, endian=endian, entry=entry, functions=functions))
        if name in triples:
            record['target'] = triples[name]
        fixtures.append(record)
    source_paths = [Path(__file__).with_name(name) for name in ('fixtures.py', 'formats.py', 'programs.py')]
    bundle = dict(schema=1, generator='fixtures.py', fixtureUse='Self-authored tests', tools=tools(),
                  sources={p.name: sha256(p.read_bytes()).hexdigest() for p in source_paths}, fixtures=fixtures)
    path.write_text(json.dumps(bundle, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--manifest', type=Path)
    args = parser.parse_args()
    dest = args.directory.resolve()
    generate(dest)
    if args.manifest:
        write_manifest(dest, args.manifest)
