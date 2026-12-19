---
layout: default
title: Ethernaut Gatekeeper One 解題紀錄
---

# Ethernaut Gatekeeper One 解題紀錄

> OpenZeppelin Ethernaut · Level 13 · 題目連結：[Ethernaut Gatekeeper One](https://ethernaut.openzeppelin.com/level/13)

目標合約 GatekeeperOne 在 `enter` 函式上掛了三道關卡（modifier），必須三道全部通過，才能把 `entrant` 設成自己。破關目標是：**成為 `entrant`。**

---

## 1. 題目說明

```solidity
contract GatekeeperOne {
    address public entrant;

    modifier gateOne() {
        require(msg.sender != tx.origin);
        _;
    }

    modifier gateTwo() {
        require(gasleft() % 8191 == 0);
        _;
    }

    modifier gateThree(bytes8 _gateKey) {
        require(uint32(uint64(_gateKey)) == uint16(uint64(_gateKey)), "part one");
        require(uint32(uint64(_gateKey)) != uint64(_gateKey), "part two");
        require(uint32(uint64(_gateKey)) == uint16(uint160(tx.origin)), "part three");
        _;
    }

    function enter(bytes8 _gateKey) public gateOne gateTwo gateThree(_gateKey) returns (bool) {
        entrant = tx.origin;
        return true;
    }
}
```

modifier 就是「函式執行前要先過的檢查」。`enter` 掛了 gateOne、gateTwo、gateThree，三道全部通過，才會執行到 `entrant = tx.origin`。

---

## 2. 預備知識

### msg.sender 與 tx.origin

- `tx.origin`：最初發起整筆交易的外部帳戶（一定是人的錢包），整筆交易中不變。
- `msg.sender`：直接呼叫當前函式的上一棒。
- 用錢包直接呼叫時，兩者相等；透過中間合約呼叫時，`msg.sender` 是中間合約、`tx.origin` 是錢包，兩者不同。

### gas 與 gasleft()

每筆交易都要付 gas 當作執行的燃料，合約每執行一個指令就消耗一點。`gasleft()` 是「執行到當下這一行時，這筆交易還剩多少 gas」。

### 位元、位元組與型別轉換

- 1 byte（位元組）= 8 bit（位元）。`uintN` 的 N 是位元數，換算位元組為 N ÷ 8：`uint16` = 2 byte、`uint32` = 4 byte、`uint64` = 8 byte、`uint160` = 20 byte（一個地址）。
- **縮小型別時，保留最右邊（低位）的位元組，丟掉左邊（高位）的。** 例如把 8 byte 的值轉成 `uint32`，只留最右 4 byte。

---

## 3. 代碼解說

`enter` 要通過三個 modifier。gateOne 檢查呼叫者身分，gateTwo 檢查剩餘 gas，gateThree 檢查傳入的鑰匙 `_gateKey` 是否符合特定的位元格式。三道門彼此獨立，各用不同技巧通過。

---

## 4. 漏洞分析（三道門）

### gate 1：`msg.sender != tx.origin`

要求直接呼叫者不等於最初的錢包。用錢包直接呼叫會因兩者相等被擋下。**解法：透過一個中間合約去呼叫 `enter`**，此時 `msg.sender` 是中間合約、`tx.origin` 是錢包，兩者不同即通過。這道門的本質是「強迫攻擊必須透過合約進行」。

### gate 2：`gasleft() % 8191 == 0`

要求執行到此時的剩餘 gas 剛好是 8191 的倍數。由於中間經過多個步驟，手算無法精準預測剩餘 gas。**解法：暴力掃描**——每把呼叫的 gas 加 1，`gasleft()` 也跟著 +1，餘數會連續變化；連續試 **8191** 個值，必有一次餘數為 0（因為餘數範圍是 0～8190，共 8191 種，掃滿一圈必涵蓋 0）。

### gate 3：三個型別轉換條件

把 `_gateKey`（8 byte）的位元組由右到左記為 B7～B0。依「縮小型別留低位」：`uint64` 留全部 8 格、`uint32` 留最右 4 格（B3 B2 B1 B0）、`uint16` 留最右 2 格（B1 B0）。

| slot | LibraryContract 以為 | 條件拆解 |
|------|---------------------|---------|
| part one | `uint32 == uint16` | 低 4 byte = 低 2 byte → **B3、B2 必須為 0** |
| part two | `uint32 != uint64` | 低 4 byte ≠ 全 8 byte → **B7～B4 至少一個非零** |
| part three | `uint32 == uint16(tx.origin)` | 低 2 byte = **你地址的最後 2 byte** |

鑰匙格式總結：

| byte | 要求 |
|------|------|
| B7 B6 B5 B4 | 不能全為 0 |
| B3 B2 | 必須為 0 |
| B1 B0 | = 你地址最後 2 byte |

---

## 5. 攻擊合約

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract GatekeeperOneAttack {
    function attack(address _target) public {
        // gate 3：取 tx.origin 最後 8 byte，再用遮罩把 B3 B2 清零
        bytes8 key = bytes8(uint64(uint160(tx.origin)) & 0xFFFFFFFF0000FFFF);

        // gate 2：迴圈掃 8191 個連續 gas 值，保證有一個讓 gasleft() % 8191 == 0
        for (uint256 i = 0; i < 8191; i++) {
            // gate 1：由本合約呼叫 enter，msg.sender 是本合約、tx.origin 是你 → 不相等
            (bool success, ) = _target.call{gas: 800000 + i}(
                abi.encodeWithSignature("enter(bytes8)", key)
            );
            if (success) {
                break;
            }
        }
    }
}
```

鑰匙的構造 `bytes8(uint64(uint160(tx.origin)) & 0xFFFFFFFF0000FFFF)`：

1. `uint160(tx.origin)`：地址是 20 byte，轉成同大小的數字，才能做位元運算（`address` 型別不能直接做 `&` 或縮型別）。
2. `uint64(...)`：切掉前面 12 byte，只留地址最後 8 byte（B7～B0）。
3. `& 0xFFFFFFFF0000FFFF`：遮罩對應 `FF FF FF FF 00 00 FF FF`，`FF` 保留、`00` 清零，於是把 B3 B2 清成 0，其餘保留。

遮罩後結果 `A7 A6 A5 A4 00 00 A1 A0` 同時滿足三條：B7～B4 非零（part two）、B3 B2 為 0（part one）、B1 B0 為地址尾碼（part three）。

> 這裡用 `tx.origin` 而非 `msg.sender` 來算 key，因為 gate 3 part three 要對上的是你的錢包尾碼，而攻擊合約裡 `tx.origin` 就是你。

---

## 6. 解題思路

### 整體策略

破關目標是成為 `entrant`，而唯一能設定 `entrant` 的途徑就是成功呼叫 `enter`，前提是通過 gate 1、gate 2、gate 3 三道門。三道門看似各自獨立，但它們其實互相呼應，把攻擊方式收斂到同一條路上：

- **gate 1 強迫你用合約來攻擊**：因為 `msg.sender != tx.origin` 只有在「透過中間合約呼叫」時才成立，用錢包直接打一定被擋。
- **gate 2 要求你精準控制 gas**：而「用迴圈反覆試不同 gas」這件事，本來就只能寫在合約裡用程式完成。
- **gate 3 要求你帶一把特定格式的鑰匙**：這把鑰匙需要用 `tx.origin` 計算並做位元遮罩，同樣適合在合約裡算。

三者合起來，等於逼你走向唯一解法：**寫一個攻擊合約，在裡面算好鑰匙、用迴圈掃 gas，再去呼叫 `enter`。**

### 三道門各自怎麼過

**gate 1——製造身分差異。** 讓攻擊合約去呼叫 `enter`，呼叫鏈變成「錢包 → 攻擊合約 → GatekeeperOne」。此時目標看到的 `msg.sender` 是攻擊合約、`tx.origin` 是錢包，兩者不同，自動通過。

**gate 2——暴力湊 gas。** 每把呼叫的 gas 加 1，`gasleft()` 在 gateTwo 那行也跟著 +1，餘數會連續變化。餘數對 8191 取餘的範圍是 0～8190，共 8191 種，所以只要連續試 8191 個 gas 值，必有一次餘數為 0。迴圈 `for (i = 0; i < 8191; i++)` 配合 `gas: 800000 + i` 即可保證命中；一旦某圈成功就 `break`。

**gate 3——構造鑰匙。** 依「縮小型別留低位」推出鑰匙格式：低 2 byte 要等於地址尾碼、中間 2 byte 要清零、高 4 byte 至少一個非零。用一行 `bytes8(uint64(uint160(tx.origin)) & 0xFFFFFFFF0000FFFF)` 就能把地址修成符合格式的鑰匙。

### 準備順序 vs 檢查順序

三道門被**檢查**的順序固定是 gate 1 → gate 2 → gate 3（modifier 由左到右套用）。但攻擊合約是按**準備**的順序由內而外寫，兩者不同，容易混淆：

1. **鑰匙要最先算好**——它是 `call` 的參數，必須先備妥才能傳進呼叫，所以 gate 3 的程式碼寫在最前面。
2. **gas 掃描迴圈包在中間**——gate 2 是「反覆換 gas 去試」，本質是一個包住呼叫的迴圈。
3. **呼叫動作在最裡面**——這個 `call` 一發出，gate 1 就自動成立（合約呼叫目標，`msg.sender` ≠ `tx.origin`）。gate 1 不需要額外程式，是「用合約呼叫」這個動作本身造成的。

所以程式碼看起來像是把門反著寫（gate 3 → gate 2 → gate 1），其實只是「由內而外」的準備結構，門的檢查順序並沒有改變。

### 執行時實際發生什麼

執行時，前面幾圈都是過了 gate 1、卡在 gate 2（gas 餘數不對）就 revert，`success = false`，迴圈繼續；直到某一圈（i = k）gas 剛好湊中，才一路過 gate 2、gate 3，執行 `entrant = tx.origin`，`success = true`，`break` 結束：

```
i=0 : gate1 ✓ → gate2 ✗（revert，success=false）
i=1 : gate1 ✓ → gate2 ✗（revert，success=false）
 ...
i=k : gate1 ✓ → gate2 ✓ → gate3 ✓ → entrant = tx.origin（你）✓ → break
```

注意只有 i=k 那一圈才會真正跑到 gate 3——因為前面每圈都在 gate 2 就被擋下 revert 了，根本到不了 gate 3。而 gate 3 之所以一到就過，是因為鑰匙在迴圈開始前就已經算好、每圈都帶著同一把正確的鑰匙。

---

## 7. 解題方法

1. 在 Ethernaut 的 Gatekeeper One 頁面按 **Get new instance**，於主控台用 `contract.address` 記下目標位址。
2. 在 Remix 新建檔案貼上攻擊合約。Compiler 選 0.8.x，**關掉 Optimizer**（gas 行為較穩定），按 Compile。
3. Deploy & Run 選 **Injected Provider**，連到與 Ethernaut 同一條測試網、同一帳戶，Deploy 攻擊合約。
4. 展開攻擊合約，在 `attack` 填入題目**實例位址**，送交易前把 **gas limit 開大（3,000,000 以上）**，送出。
5. 驗證：回 Ethernaut 主控台 `await contract.entrant()`，回傳自己的位址即成功。
6. 按 **Submit instance** 破關。

> **若 entrant 沒變：** 幾乎都是 gate 2 的 gas 沒湊中。可確認 Optimizer 已關、把呼叫 gas 改成 `i + 8191 * 3`、送交易的 gas limit 開更大，或換一個 compiler 小版本再試。
