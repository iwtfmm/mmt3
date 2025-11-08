import math


p=int(input("p:"))
q=int(input("q:"))
n=p*q
k=(p-1)*(q-1)
t=math.lcm(p-1,q-1)

e=[]
i=t+1
while i<=k:
    e.append(i)
    i+=t
total=0
for sum in e:
    total+=sum

print(total)
