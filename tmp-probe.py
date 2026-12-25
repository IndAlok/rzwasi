import unicorn, inspect
from unicorn import arm_const, arm64_const, mips_const, ppc_const
print(unicorn.__version__, unicorn.uc_version())
print([n for n in dir(mips_const) if 'FC' in n or 'CPU' in n or 'STATUS' in n or 'CP0' in n or 'HI' in n])
print([n for n in dir(ppc_const) if 'REG' in n and not n[-1].isdigit()], [n for n in dir(ppc_const) if 'CPU' in n][-12:])
print([n for n in dir(arm_const) if 'CPU' in n or 'FP' in n or 'C1' in n])
print([n for n in dir(arm64_const) if 'CPU' in n], hasattr(unicorn.Uc, 'ctl_set_cpu_model'))
