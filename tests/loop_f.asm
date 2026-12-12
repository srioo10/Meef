0000000000400480 <f>:
  400480:	test   edi,edi
  400482:	jle    4004b4 <f+0x34>
  400484:	mov    edx,0x0
  400489:	mov    eax,0x0
  40048e:	nop    DWORD PTR [rax+0x0]
  400495:	data16 cs nop WORD PTR [rax+rax*1+0x0]
  4004a0:	lea    ecx,[rax+rdx*1]
  4004a3:	sub    eax,0x1
  4004a6:	test   dl,0x1
  4004a9:	cmovne eax,ecx
  4004ac:	add    edx,0x1
  4004af:	cmp    edi,edx
  4004b1:	jne    4004a0 <f+0x20>
  4004b3:	ret
  4004b4:	mov    eax,0x0
  4004b9:	ret

