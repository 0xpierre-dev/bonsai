.text
.syntax unified
.p2align 2
.global crypto_hashblocks_sha512_m4nofpu_inner
.type crypto_hashblocks_sha512_m4nofpu_inner,%function
.thumb
.thumb_func
crypto_hashblocks_sha512_m4nofpu_inner:
push {r4,r5,r6,r7,r8,r9,r10,r11,r14}
sub.w sp,sp,#288
strd r0,r1,[sp,#0]
sub r1,r2,#128
strd r1,r3,[sp,#8]
ldr r1,[r0]
ldr r2,[r0,#4]
ldr r3,[r0,#8]
ldr r4,[r0,#12]
ldr r5,[r0,#16]
ldr r6,[r0,#20]
ldr.w r7,[r0,#24]
ldr r8,[r0,#28]
rev r2,r2
rev r1,r1
rev r4,r4
rev r3,r3
rev r6,r6
rev r5,r5
rev r8,r8
rev.w r7,r7
strd r2,r1,[sp,#16]
strd r4,r3,[sp,#24]
strd r6,r5,[sp,#32]
strd r8,r7,[sp,#40]
strd r2,r1,[sp,#48]
strd r4,r3,[sp,#56]
strd r6,r5,[sp,#64]
strd r8,r7,[sp,#72]
ldr r1,[r0,#32]
ldr r2,[r0,#36]
ldr r3,[r0,#40]
ldr r4,[r0,#44]
ldr r5,[r0,#48]
ldr r6,[r0,#52]
ldr r7,[r0,#56]
ldr r0,[r0,#60]
rev r2,r2
rev r1,r1
rev r4,r4
rev r3,r3
rev r6,r6
rev r5,r5
rev r0,r0
rev r7,r7
strd r2,r1,[sp,#80]
strd r4,r3,[sp,#88]
strd r6,r5,[sp,#96]
strd r0,r7,[sp,#104]
strd r2,r1,[sp,#112]
strd r4,r3,[sp,#120]
strd r6,r5,[sp,#128]
strd r0,r7,[sp,#136]
._mainloop:
ldr.w r0,[sp,#4]
ldr r1,[r0],#4
ldr r2,[r0],#4
ldr r3,[r0],#4
ldr r4,[r0],#4
ldr r5,[r0],#4
ldr r6,[r0],#4
ldr r7,[r0],#4
ldr r8,[r0],#4
rev r2,r2
rev r1,r1
rev r4,r4
rev r3,r3
rev r6,r6
rev r5,r5
rev r8,r8
rev.w r7,r7
strd r2,r1,[sp,#144]
strd r4,r3,[sp,#152]
strd r6,r5,[sp,#160]
strd r8,r7,[sp,#168]
ldr r1,[r0],#4
ldr r2,[r0],#4
ldr r3,[r0],#4
ldr r4,[r0],#4
ldr r5,[r0],#4
ldr r6,[r0],#4
ldr r7,[r0],#4
ldr r8,[r0],#4
rev r2,r2
rev r1,r1
rev r4,r4
rev r3,r3
rev r6,r6
rev r5,r5
rev r8,r8
rev.w r7,r7
strd r2,r1,[sp,#176]
strd r4,r3,[sp,#184]
strd r6,r5,[sp,#192]
strd r8,r7,[sp,#200]
ldr r1,[r0],#4
ldr r2,[r0],#4
ldr r3,[r0],#4
ldr r4,[r0],#4
ldr r5,[r0],#4
ldr r6,[r0],#4
ldr r7,[r0],#4
ldr r8,[r0],#4
rev r2,r2
rev r1,r1
rev r4,r4
rev r3,r3
rev r6,r6
rev r5,r5
rev r8,r8
rev.w r7,r7
strd r2,r1,[sp,#208]
strd r4,r3,[sp,#216]
strd r6,r5,[sp,#224]
strd r8,r7,[sp,#232]
ldr r1,[r0],#4
ldr r2,[r0],#4
ldr r3,[r0],#4
ldr r4,[r0],#4
ldr r5,[r0],#4
ldr r6,[r0],#4
ldr r7,[r0],#4
ldr r8,[r0],#4
rev r2,r2
rev r1,r1
rev r4,r4
rev r3,r3
rev r6,r6
rev r5,r5
rev r8,r8
rev.w r7,r7
strd r2,r1,[sp,#240]
strd r4,r3,[sp,#248]
strd r6,r5,[sp,#256]
strd r8,r7,[sp,#264]
str r0,[sp,#4]
mov r0,80
str r0,[sp,#272]
._innerloop:
ldr r0,[sp,#12]
ldr r1,[sp,#72]
ldr r2,[sp,#76]
ldr r3,[sp,#112]
ldr r4,[sp,#116]
ldr r5,[sp,#120]
ldr r6,[sp,#124]
ldr r7,[sp,#128]
ldr r8,[sp,#132]
ldr r9,[sp,#136]
ldr r10,[sp,#140]
ldr r11,[sp,#144]
ldr r12,[sp,#148]
mov r14,0x800000
adds r9,r9,r11
adc r10,r10,r12
ldr r11,[r0],#4
ldr r12,[r0],#4
adds r9,r9,r11
adc r10,r10,r12
umull r12,r11,r3,r14
umlal r11,r12,r4,r14
eor r12,r12,r3,LSR #18
eor r12,r12,r4,LSL #14
eor r12,r12,r3,LSR #14
eor r12,r12,r4,LSL #18
eor r11,r11,r4,LSR #18
eor r11,r11,r3,LSL #14
eor r11,r11,r4,LSR #14
eor r11,r11,r3,LSL #18
adds r9,r9,r12
adc r10,r10,r11
and r5,r3,r5
bic r3,r7,r3
eor r3,r5,r3
adds r3,r9,r3
and r5,r4,r6
bic r4,r8,r4
eor r4,r5,r4
adc r4,r10,r4
adds r1,r1,r3
adc r2,r2,r4
str r1,[sp,#12]
str r2,[sp,#72]
ldr r5,[sp,#48]
ldr r6,[sp,#52]
ldr r7,[sp,#56]
ldr r8,[sp,#60]
ldr r9,[sp,#64]
ldr r10,[sp,#68]
mov r11,0x2000000
umull r14,r12,r5,r11
umlal r12,r14,r6,r11
eor r11,r14,r6,LSR #2
eor r11,r11,r5,LSL #30
eor r11,r11,r5,LSR #28
eor r11,r11,r6,LSL #4
eor r12,r12,r5,LSR #2
eor r12,r12,r6,LSL #30
eor r12,r12,r6,LSR #28
eor r12,r12,r5,LSL #4
adds r3,r3,r11
adc r4,r4,r12
eor r11,r7,r9
and r5,r11,r5
and r7,r7,r9
eor r5,r5,r7
adds.w r3,r3,r5
eor r5,r8,r10
and r5,r5,r6
and r6,r8,r10
eor r5,r5,r6
adc r4,r4,r5
strd r3,r4,[sp,#64]
ldr r3,[sp,#112]
ldr r4,[sp,#116]
ldr r5,[sp,#120]
ldr r6,[sp,#124]
ldr.w r7,[sp,#128]
ldr r8,[sp,#132]
ldr r11,[sp,#152]
ldr r12,[sp,#156]
mov r14,0x800000
adds r7,r7,r11
adc r8,r8,r12
ldr r11,[r0],#4
ldr r12,[r0],#4
adds r7,r7,r11
adc r8,r8,r12
umull r12,r11,r1,r14
umlal r11,r12,r2,r14
eor r12,r12,r1,LSR #18
eor r12,r12,r2,LSL #14
eor r12,r12,r1,LSR #14
eor r12,r12,r2,LSL #18
eor r11,r11,r2,LSR #18
eor r11,r11,r1,LSL #14
eor r11,r11,r2,LSR #14
eor r11,r11,r1,LSL #18
adds r7,r7,r12
adc r8,r8,r11
and r3,r1,r3
bic r1,r5,r1
eor r1,r3,r1
adds.w r1,r7,r1
and r3,r2,r4
bic r2,r6,r2
eor r2,r3,r2
adc r2,r8,r2
adds r3,r9,r1
adc r4,r10,r2
strd r3,r4,[sp,#128]
ldr r5,[sp,#64]
ldr r6,[sp,#68]
ldr.w r7,[sp,#48]
ldr r8,[sp,#52]
ldr r9,[sp,#56]
ldr r10,[sp,#60]
mov r11,0x2000000
umull r14,r12,r5,r11
umlal r12,r14,r6,r11
eor r11,r14,r6,LSR #2
eor r11,r11,r5,LSL #30
eor r11,r11,r5,LSR #28
eor r11,r11,r6,LSL #4
eor r12,r12,r5,LSR #2
eor r12,r12,r6,LSL #30
eor r12,r12,r6,LSR #28
eor r12,r12,r5,LSL #4
adds r1,r1,r11
adc r2,r2,r12
eor r11,r7,r9
and r5,r11,r5
and r7,r7,r9
eor r5,r5,r7
adds.w r1,r1,r5
eor r5,r8,r10
and r5,r5,r6
and r6,r8,r10
eor r5,r5,r6
adc r2,r2,r5
strd r1,r2,[sp,#56]
ldr r1,[sp,#12]
ldr r2,[sp,#72]
ldr r5,[sp,#112]
ldr r6,[sp,#116]
ldr.w r7,[sp,#120]
ldr r8,[sp,#124]
ldr r11,[sp,#160]
ldr r12,[sp,#164]
mov r14,0x800000
adds r7,r7,r11
adc r8,r8,r12
ldr r11,[r0],#4
ldr r12,[r0],#4
adds r7,r7,r11
adc r8,r8,r12
umull r12,r11,r3,r14
umlal r11,r12,r4,r14
eor r12,r12,r3,LSR #18
eor r12,r12,r4,LSL #14
eor r12,r12,r3,LSR #14
eor r12,r12,r4,LSL #18
eor r11,r11,r4,LSR #18
eor r11,r11,r3,LSL #14
eor r11,r11,r4,LSR #14
eor r11,r11,r3,LSL #18
adds r7,r7,r12
adc r8,r8,r11
and r1,r3,r1
bic r3,r5,r3
eor r1,r1,r3
adds.w r1,r7,r1
and r2,r4,r2
bic r3,r6,r4
eor r2,r2,r3
adc r2,r8,r2
adds r3,r9,r1
adc r4,r10,r2
strd r3,r4,[sp,#120]
ldr r5,[sp,#56]
ldr r6,[sp,#60]
ldr.w r7,[sp,#64]
ldr r8,[sp,#68]
ldr r9,[sp,#48]
ldr r10,[sp,#52]
mov r11,0x2000000
umull r14,r12,r5,r11
umlal r12,r14,r6,r11
eor r11,r14,r6,LSR #2
eor r11,r11,r5,LSL #30
eor r11,r11,r5,LSR #28
eor r11,r11,r6,LSL #4
eor r12,r12,r5,LSR #2
eor r12,r12,r6,LSL #30
eor r12,r12,r6,LSR #28
eor r12,r12,r5,LSL #4
adds r1,r1,r11
adc r2,r2,r12
eor r11,r7,r9
and r5,r11,r5
and r7,r7,r9
eor r5,r5,r7
adds.w r1,r1,r5
eor r5,r8,r10
and r5,r5,r6
and r6,r8,r10
eor r5,r5,r6
adc r2,r2,r5
strd r1,r2,[sp,#48]
ldr r1,[sp,#128]
ldr r2,[sp,#132]
ldr r5,[sp,#12]
ldr r6,[sp,#72]
ldr.w r7,[sp,#112]
ldr r8,[sp,#116]
ldr r11,[sp,#168]
ldr r12,[sp,#172]
mov r14,0x800000
adds r7,r7,r11
adc r8,r8,r12
ldr r11,[r0],#4
ldr r12,[r0],#4
adds r7,r7,r11
adc r8,r8,r12
umull r12,r11,r3,r14
umlal r11,r12,r4,r14
eor r12,r12,r3,LSR #18
eor r12,r12,r4,LSL #14
eor r12,r12,r3,LSR #14
eor r12,r12,r4,LSL #18
eor r11,r11,r4,LSR #18
eor r11,r11,r3,LSL #14
eor r11,r11,r4,LSR #14
eor r11,r11,r3,LSL #18
adds r7,r7,r12
adc r8,r8,r11
and r1,r3,r1
bic r3,r5,r3
eor r1,r1,r3
adds.w r1,r7,r1
and r2,r4,r2
bic r3,r6,r4
eor r2,r2,r3
adc r2,r8,r2
adds r3,r9,r1
adc r4,r10,r2
strd r3,r4,[sp,#112]
ldr r5,[sp,#48]
ldr r6,[sp,#52]
ldr.w r7,[sp,#56]
ldr r8,[sp,#60]
ldr r9,[sp,#64]
ldr r10,[sp,#68]
mov r11,0x2000000
umull r14,r12,r5,r11
umlal r12,r14,r6,r11
eor r11,r14,r6,LSR #2
eor r11,r11,r5,LSL #30
eor r11,r11,r5,LSR #28
eor r11,r11,r6,LSL #4
eor r12,r12,r5,LSR #2
eor r12,r12,r6,LSL #30
eor r12,r12,r6,LSR #28
eor r12,r12,r5,LSL #4
adds r1,r1,r11
adc r2,r2,r12
eor r11,r7,r9
and r5,r11,r5
and r7,r7,r9
eor r5,r5,r7
adds.w r1,r1,r5
eor r5,r8,r10
and r5,r5,r6
and r6,r8,r10
eor r5,r5,r6
adc r2,r2,r5
strd r1,r2,[sp,#276]
ldr r1,[sp,#120]
ldr r2,[sp,#124]
ldr r5,[sp,#128]
ldr r6,[sp,#132]
ldr.w r7,[sp,#12]
ldr r8,[sp,#72]
ldr r11,[sp,#176]
ldr r12,[sp,#180]
mov r14,0x800000
adds r7,r7,r11
adc r8,r8,r12
ldr r11,[r0],#4
ldr r12,[r0],#4
adds r7,r7,r11
adc r8,r8,r12
umull r12,r11,r3,r14
umlal r11,r12,r4,r14
eor r12,r12,r3,LSR #18
eor r12,r12,r4,LSL #14
eor r12,r12,r3,LSR #14
eor r12,r12,r4,LSL #18
eor r11,r11,r4,LSR #18
eor r11,r11,r3,LSL #14
eor r11,r11,r4,LSR #14
eor r11,r11,r3,LSL #18
adds r7,r7,r12
adc r8,r8,r11
and r1,r3,r1
bic r3,r5,r3
eor r1,r1,r3
adds.w r1,r7,r1
and r2,r4,r2
bic r3,r6,r4
eor r2,r2,r3
adc r2,r8,r2
adds r3,r9,r1
adc r4,r10,r2
strd r3,r4,[sp,#136]
ldr r5,[sp,#276]
ldr r6,[sp,#280]
ldr.w r7,[sp,#48]
ldr r8,[sp,#52]
ldr r9,[sp,#56]
ldr r10,[sp,#60]
mov r11,0x2000000
umull r14,r12,r5,r11
umlal r12,r14,r6,r11
eor r11,r14,r6,LSR #2
eor r11,r11,r5,LSL #30
eor r11,r11,r5,LSR #28
eor r11,r11,r6,LSL #4
eor r12,r12,r5,LSR #2
eor r12,r12,r6,LSL #30
eor r12,r12,r6,LSR #28
eor r12,r12,r5,LSL #4
adds r1,r1,r11
adc r2,r2,r12
eor r11,r7,r9
and r5,r11,r5
and r7,r7,r9
eor r5,r5,r7
adds.w r1,r1,r5
eor r5,r8,r10
and r5,r5,r6
and r6,r8,r10
eor r5,r5,r6
adc r2,r2,r5
strd r1,r2,[sp,#72]
ldr r1,[sp,#112]
ldr r2,[sp,#116]
ldr r5,[sp,#120]
ldr r6,[sp,#124]
ldr.w r7,[sp,#128]
ldr r8,[sp,#132]
ldr r11,[sp,#184]
ldr r12,[sp,#188]
mov r14,0x800000
adds r7,r7,r11
adc r8,r8,r12
ldr r11,[r0],#4
ldr r12,[r0],#4
adds r7,r7,r11
adc r8,r8,r12
umull r12,r11,r3,r14
umlal r11,r12,r4,r14
eor r12,r12,r3,LSR #18
eor r12,r12,r4,LSL #14
eor r12,r12,r3,LSR #14
eor r12,r12,r4,LSL #18
eor r11,r11,r4,LSR #18
eor r11,r11,r3,LSL #14
eor r11,r11,r4,LSR #14
eor r11,r11,r3,LSL #18
adds r7,r7,r12
adc r8,r8,r11
and r1,r3,r1
bic r3,r5,r3
eor r1,r1,r3
adds.w r1,r7,r1
and r2,r4,r2
bic r3,r6,r4
eor r2,r2,r3
adc r2,r8,r2
adds r3,r9,r1
adc r4,r10,r2
strd r3,r4,[sp,#128]
ldr r5,[sp,#72]
ldr r6,[sp,#76]
ldr.w r7,[sp,#276]
ldr r8,[sp,#280]
ldr r9,[sp,#48]
ldr r10,[sp,#52]
mov r11,0x2000000
umull r14,r12,r5,r11
umlal r12,r14,r6,r11
eor r11,r14,r6,LSR #2
eor r11,r11,r5,LSL #30
eor r11,r11,r5,LSR #28
eor r11,r11,r6,LSL #4
eor r12,r12,r5,LSR #2
eor r12,r12,r6,LSL #30
eor r12,r12,r6,LSR #28
eor r12,r12,r5,LSL #4
adds r1,r1,r11
adc r2,r2,r12
eor r11,r7,r9
and r5,r11,r5
and r7,r7,r9
eor r5,r5,r7
adds.w r1,r1,r5
eor r5,r8,r10
and r5,r5,r6
and r6,r8,r10
eor r5,r5,r6
adc r2,r2,r5
strd r1,r2,[sp,#64]
ldr r1,[sp,#136]
ldr r2,[sp,#140]
ldr r5,[sp,#112]
ldr r6,[sp,#116]
ldr.w r7,[sp,#120]
ldr r8,[sp,#124]
ldr r11,[sp,#192]
ldr r12,[sp,#196]
mov r14,0x800000
adds r7,r7,r11
adc r8,r8,r12
ldr r11,[r0],#4
ldr r12,[r0],#4
adds r7,r7,r11
adc r8,r8,r12
umull r12,r11,r3,r14
umlal r11,r12,r4,r14
eor r12,r12,r3,LSR #18
eor r12,r12,r4,LSL #14
eor r12,r12,r3,LSR #14
eor r12,r12,r4,LSL #18
eor r11,r11,r4,LSR #18
eor r11,r11,r3,LSL #14
eor r11,r11,r4,LSR #14
eor r11,r11,r3,LSL #18
adds r7,r7,r12
adc r8,r8,r11
and r1,r3,r1
bic r3,r5,r3
eor r1,r1,r3
adds.w r1,r7,r1
and r2,r4,r2
bic r3,r6,r4
eor r2,r2,r3
adc r2,r8,r2
adds r3,r9,r1
adc r4,r10,r2
strd r3,r4,[sp,#120]
ldr r5,[sp,#64]
ldr r6,[sp,#68]
ldr.w r7,[sp,#72]
ldr r8,[sp,#76]
ldr r9,[sp,#276]
ldr r10,[sp,#280]
mov r11,0x2000000
umull r14,r12,r5,r11
umlal r12,r14,r6,r11
eor r11,r14,r6,LSR #2
eor r11,r11,r5,LSL #30
eor r11,r11,r5,LSR #28
eor r11,r11,r6,LSL #4
eor r12,r12,r5,LSR #2
eor r12,r12,r6,LSL #30
eor r12,r12,r6,LSR #28
eor r12,r12,r5,LSL #4
adds r1,r1,r11
adc r2,r2,r12
eor r11,r7,r9
and r5,r11,r5
and r7,r7,r9
eor r5,r5,r7
adds.w r1,r1,r5
eor r5,r8,r10
and r5,r5,r6
and r6,r8,r10
eor r5,r5,r6
adc r2,r2,r5
strd r1,r2,[sp,#56]
ldr r1,[sp,#128]
ldr r2,[sp,#132]
ldr r5,[sp,#136]
ldr r6,[sp,#140]
ldr.w r7,[sp,#112]
ldr r8,[sp,#116]
ldr r11,[sp,#200]
ldr r12,[sp,#204]
mov r14,0x800000
adds r7,r7,r11
adc r8,r8,r12
ldr r11,[r0],#4
ldr r12,[r0],#4
adds r7,r7,r11
adc r8,r8,r12
umull r12,r11,r3,r14
umlal r11,r12,r4,r14
eor r12,r12,r3,LSR #18
eor r12,r12,r4,LSL #14
eor r12,r12,r3,LSR #14
eor r12,r12,r4,LSL #18
eor r11,r11,r4,LSR #18
eor r11,r11,r3,LSL #14
eor r11,r11,r4,LSR #14
eor r11,r11,r3,LSL #18
adds r7,r7,r12
adc r8,r8,r11
and r1,r3,r1
bic r3,r5,r3
eor r1,r1,r3
adds.w r1,r7,r1
and r2,r4,r2
bic r3,r6,r4
eor r2,r2,r3
adc r2,r8,r2
adds r3,r9,r1
adc r4,r10,r2
strd r3,r4,[sp,#112]
ldr r3,[sp,#56]
ldr r4,[sp,#60]
ldr r5,[sp,#64]
ldr r6,[sp,#68]
ldr.w r7,[sp,#72]
ldr r8,[sp,#76]
mov r9,0x2000000
umull r11,r10,r3,r9
umlal r10,r11,r4,r9
eor r9,r11,r4,LSR #2
eor r9,r9,r3,LSL #30
eor r9,r9,r3,LSR #28
eor r9,r9,r4,LSL #4
eor r10,r10,r3,LSR #2
eor r10,r10,r4,LSL #30
eor r10,r10,r4,LSR #28
eor r10,r10,r3,LSL #4
adds r1,r1,r9
adc r2,r2,r10
eor r9,r5,r7
and r3,r9,r3
and r5,r5,r7
eor r3,r3,r5
adds.w r1,r1,r3
eor r3,r6,r8
and r3,r3,r4
and r4,r6,r8
eor r3,r3,r4
adc r2,r2,r3
strd r1,r2,[sp,#48]
str r0,[sp,#12]
ldr r0,[sp,#272]
subs r0,r0,#8
beq ._endinnerloop
str r0,[sp,#272]
cmp r0,#8
beq ._nearend
mov r0,0x1000000
mov r1,0x2000
ldr r2,[sp,#144]
ldr r3,[sp,#148]
ldr r4,[sp,#152]
ldr r5,[sp,#156]
ldr r6,[sp,#256]
ldr.w r7,[sp,#260]
ldr r8,[sp,#216]
ldr r9,[sp,#220]
umull r11,r10,r7,r1
umlal r10,r11,r6,r1
eor r11,r11,r6,LSR #6
eor r11,r11,r7,LSL #26
eor r11,r11,r7,LSR #29
eor r11,r11,r6,LSL #3
eor r10,r10,r7,LSR #6
eor r10,r10,r6,LSR #29
eor r10,r10,r7,LSL #3
adds r2,r2,r11
adc r3,r3,r10
umull r11,r10,r5,r0
umlal r10,r11,r4,r0
eors r11,r11,r4,LSR #1
eors r10,r10,r5,RRX
eor r11,r11,r5,LSL #31
eor r11,r11,r4,LSR #7
eor r11,r11,r5,LSL #25
eor r10,r10,r5,LSR #7
adds r2,r2,r11
adc r3,r3,r10
adds r2,r2,r8
adc r3,r3,r9
strd r8,r9,[sp,#152]
ldrd r8,r9,[sp,#264]
strd r2,r3,[sp,#144]
umull r11,r10,r9,r1
umlal r10,r11,r8,r1
eor r11,r11,r8,LSR #6
eor r11,r11,r9,LSL #26
eor r11,r11,r9,LSR #29
eor r11,r11,r8,LSL #3
eor r10,r10,r9,LSR #6
eor r10,r10,r8,LSR #29
eor r10,r10,r9,LSL #3
adds r4,r4,r11
adc r5,r5,r10
ldrd r10,r11,[sp,#160]
umull r14,r12,r11,r0
umlal r12,r14,r10,r0
eors r14,r14,r10,LSR #1
eors r12,r12,r11,RRX
eor r14,r14,r11,LSL #31
eor r14,r14,r10,LSR #7
eor r14,r14,r11,LSL #25
eor r12,r12,r11,LSR #7
adds r4,r4,r14
adc r5,r5,r12
ldrd r12,r14,[sp,#224]
adds r4,r4,r12
adc r5,r5,r14
strd r12,r14,[sp,#160]
strd r4,r5,[sp,#216]
umull r14,r12,r3,r1
umlal r12,r14,r2,r1
eor r14,r14,r2,LSR #6
eor r14,r14,r3,LSL #26
eor r14,r14,r3,LSR #29
eor r14,r14,r2,LSL #3
eor r12,r12,r3,LSR #6
eor r2,r12,r2,LSR #29
eor r2,r2,r3,LSL #3
adds r3,r10,r14
adc r2,r11,r2
ldrd r10,r11,[sp,#168]
umull r14,r12,r11,r0
umlal r12,r14,r10,r0
eors r14,r14,r10,LSR #1
eors r12,r12,r11,RRX
eor r14,r14,r11,LSL #31
eor r14,r14,r10,LSR #7
eor r14,r14,r11,LSL #25
eor r12,r12,r11,LSR #7
adds r3,r3,r14
adc r2,r2,r12
ldrd r12,r14,[sp,#232]
adds r3,r3,r12
adc r2,r2,r14
strd r12,r14,[sp,#168]
strd r3,r2,[sp,#224]
umull r14,r12,r5,r1
umlal r12,r14,r4,r1
eor r14,r14,r4,LSR #6
eor r14,r14,r5,LSL #26
eor r14,r14,r5,LSR #29
eor r14,r14,r4,LSL #3
eor r12,r12,r5,LSR #6
eor r4,r12,r4,LSR #29
eor r4,r4,r5,LSL #3
adds r5,r10,r14
adc r4,r11,r4
ldrd r10,r11,[sp,#176]
umull r14,r12,r11,r0
umlal r12,r14,r10,r0
eors r14,r14,r10,LSR #1
eors r12,r12,r11,RRX
eor r14,r14,r11,LSL #31
eor r14,r14,r10,LSR #7
eor r14,r14,r11,LSL #25
eor r12,r12,r11,LSR #7
adds r5,r5,r14
adc r4,r4,r12
ldrd r12,r14,[sp,#240]
adds r5,r5,r12
adc r4,r4,r14
strd r12,r14,[sp,#176]
strd r5,r4,[sp,#232]
umull r14,r12,r2,r1
umlal r12,r14,r3,r1
eor r14,r14,r3,LSR #6
eor r14,r14,r2,LSL #26
eor r14,r14,r2,LSR #29
eor r14,r14,r3,LSL #3
eor r12,r12,r2,LSR #6
eor r3,r12,r3,LSR #29
eor r2,r3,r2,LSL #3
adds r3,r10,r14
adc r2,r11,r2
ldrd r10,r11,[sp,#184]
umull r14,r12,r11,r0
umlal r12,r14,r10,r0
eors r14,r14,r10,LSR #1
eors r12,r12,r11,RRX
eor r14,r14,r11,LSL #31
eor r14,r14,r10,LSR #7
eor r14,r14,r11,LSL #25
eor r12,r12,r11,LSR #7
adds r3,r3,r14
adc r2,r2,r12
ldrd r12,r14,[sp,#248]
adds r3,r3,r12
adc r2,r2,r14
strd r12,r14,[sp,#184]
strd r3,r2,[sp,#240]
umull r14,r12,r4,r1
umlal r12,r14,r5,r1
eor r14,r14,r5,LSR #6
eor r14,r14,r4,LSL #26
eor r14,r14,r4,LSR #29
eor r14,r14,r5,LSL #3
eor r12,r12,r4,LSR #6
eor r5,r12,r5,LSR #29
eor r4,r5,r4,LSL #3
adds r5,r10,r14
adc r4,r11,r4
ldrd r10,r11,[sp,#192]
strd r6,r7,[sp,#192]
umull r14,r12,r11,r0
umlal r12,r14,r10,r0
eors r14,r14,r10,LSR #1
eors r12,r12,r11,RRX
eor r14,r14,r11,LSL #31
eor r14,r14,r10,LSR #7
eor r14,r14,r11,LSL #25
eor r12,r12,r11,LSR #7
adds r5,r5,r14
adc r4,r4,r12
adds.w r5,r5,r6
adc r4,r4,r7
strd r5,r4,[sp,#248]
umull r7,r6,r2,r1
umlal r6,r7,r3,r1
eor r7,r7,r3,LSR #6
eor r7,r7,r2,LSL #26
eor r7,r7,r2,LSR #29
eor r7,r7,r3,LSL #3
eor r6,r6,r2,LSR #6
eor r3,r6,r3,LSR #29
eor r2,r3,r2,LSL #3
adds r3,r10,r7
adc r2,r11,r2
ldrd r6,r7,[sp,#200]
strd r8,r9,[sp,#200]
umull r11,r10,r7,r0
umlal r10,r11,r6,r0
eors r11,r11,r6,LSR #1
eors r10,r10,r7,RRX
eor r11,r11,r7,LSL #31
eor r11,r11,r6,LSR #7
eor r11,r11,r7,LSL #25
eor r10,r10,r7,LSR #7
adds r3,r3,r11
adc r2,r2,r10
adds r3,r3,r8
adc r2,r2,r9
strd r3,r2,[sp,#256]
umull r3,r2,r4,r1
umlal r2,r3,r5,r1
eor r1,r3,r5,LSR #6
eor r1,r1,r4,LSL #26
eor r1,r1,r4,LSR #29
eor r1,r1,r5,LSL #3
eor r2,r2,r4,LSR #6
eor r2,r2,r5,LSR #29
eor r2,r2,r4,LSL #3
adds r1,r6,r1
adc r2,r7,r2
ldr r3,[sp,#208]
ldr r4,[sp,#212]
ldr r5,[sp,#144]
ldr.w r6,[sp,#148]
strd r5,r6,[sp,#208]
umull r8,r7,r4,r0
umlal r7,r8,r3,r0
eors r0,r8,r3,LSR #1
eors r7,r7,r4,RRX
eor r0,r0,r4,LSL #31
eor r0,r0,r3,LSR #7
eor r0,r0,r4,LSL #25
eor r7,r7,r4,LSR #7
adds r0,r1,r0
adc r1,r2,r7
adds r0,r0,r5
adc r1,r1,r6
strd r0,r1,[sp,#264]
strd r3,r4,[sp,#144]
b ._innerloop
._nearend:
ldr r0,[sp,#208]
ldr r1,[sp,#212]
ldr r2,[sp,#216]
ldr r3,[sp,#220]
ldr r4,[sp,#224]
ldr r5,[sp,#228]
ldr r6,[sp,#232]
ldr r7,[sp,#236]
strd r0,r1,[sp,#144]
strd r2,r3,[sp,#152]
strd r4,r5,[sp,#160]
strd r6,r7,[sp,#168]
ldr r0,[sp,#240]
ldr r1,[sp,#244]
ldr r2,[sp,#248]
ldr r3,[sp,#252]
ldr r4,[sp,#256]
ldr r5,[sp,#260]
ldr r6,[sp,#264]
ldr r7,[sp,#268]
strd r0,r1,[sp,#176]
strd r2,r3,[sp,#184]
strd r4,r5,[sp,#192]
strd r6,r7,[sp,#200]
b ._innerloop
._endinnerloop:
ldr r0,[sp,#12]
sub r0,r0,#640
str r0,[sp,#12]
ldr r0,[sp,#48]
ldr r1,[sp,#52]
ldr r2,[sp,#56]
ldr r3,[sp,#60]
ldr r4,[sp,#64]
ldr r5,[sp,#68]
ldr r6,[sp,#72]
ldr r7,[sp,#76]
ldr r8,[sp,#16]
ldr r9,[sp,#20]
adds r0,r0,r8
adc r1,r1,r9
ldrd r8,r9,[sp,#24]
adds r2,r2,r8
adc r3,r3,r9
ldrd r8,r9,[sp,#32]
adds r4,r4,r8
adc r5,r5,r9
ldrd r8,r9,[sp,#40]
adds r6,r6,r8
adc r7,r7,r9
strd r0,r1,[sp,#16]
strd r2,r3,[sp,#24]
strd r4,r5,[sp,#32]
strd r6,r7,[sp,#40]
strd r0,r1,[sp,#48]
strd r2,r3,[sp,#56]
strd r4,r5,[sp,#64]
strd r6,r7,[sp,#72]
ldr r0,[sp,#112]
ldr r1,[sp,#116]
ldr r2,[sp,#120]
ldr r3,[sp,#124]
ldr r4,[sp,#128]
ldr r5,[sp,#132]
ldr r6,[sp,#136]
ldr r7,[sp,#140]
ldr r8,[sp,#80]
ldr r9,[sp,#84]
adds r0,r0,r8
adc r1,r1,r9
ldrd r8,r9,[sp,#88]
adds r2,r2,r8
adc r3,r3,r9
ldrd r8,r9,[sp,#96]
adds r4,r4,r8
adc r5,r5,r9
ldrd r8,r9,[sp,#104]
adds r6,r6,r8
adc r7,r7,r9
strd r0,r1,[sp,#80]
strd r2,r3,[sp,#88]
strd r4,r5,[sp,#96]
strd r6,r7,[sp,#104]
strd r0,r1,[sp,#112]
strd r2,r3,[sp,#120]
strd r4,r5,[sp,#128]
strd r6,r7,[sp,#136]
ldr r0,[sp,#8]
subs r0,r0,#128
str r0,[sp,#8]
bhs ._mainloop
._endmainloop:
ldr r1,[sp,#0]
ldr r2,[sp,#16]
ldr r3,[sp,#20]
ldr r4,[sp,#24]
ldr r5,[sp,#28]
ldr r6,[sp,#32]
ldr r7,[sp,#36]
ldr r8,[sp,#40]
ldr r9,[sp,#44]
rev r2,r2
rev r3,r3
rev r4,r4
rev r5,r5
rev r6,r6
rev r7,r7
rev r8,r8
rev r9,r9
str r3,[r1]
str r2,[r1,#4]
str r5,[r1,#8]
str r4,[r1,#12]
str r7,[r1,#16]
str r6,[r1,#20]
str r9,[r1,#24]
str r8,[r1,#28]
ldr r2,[sp,#80]
ldr r3,[sp,#84]
ldr r4,[sp,#88]
ldr r5,[sp,#92]
ldr r6,[sp,#96]
ldr r7,[sp,#100]
ldr r8,[sp,#104]
ldr r9,[sp,#108]
rev r2,r2
rev r3,r3
rev r4,r4
rev r5,r5
rev r6,r6
rev r7,r7
rev r8,r8
rev r9,r9
str r3,[r1,#32]
str r2,[r1,#36]
str r5,[r1,#40]
str r4,[r1,#44]
str r7,[r1,#48]
str r6,[r1,#52]
str r9,[r1,#56]
str r8,[r1,#60]
add r0,r0,#128
add.w sp,sp,#288
pop {r4,r5,r6,r7,r8,r9,r10,r11,r14}
bx lr
