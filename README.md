恢复密钥被拆成三份交给三个人保管，结果任意一份都能单独恢复，托管设计完全失效：恢复必须达到门限份数；份额必须来自不同保管人；份额必须绑定密钥标识；恢复必须留审计；销毁必须全员参与；批量处理各密钥独立。不变量：少于门限的份额永远无法恢复；同一保管人无法贡献两份。

## 契约

恢复必须达到策略门限份数才能得到主密钥。

参与恢复的份额必须来自不同保管人，同一人提交多份不能凑数。

每一份份额必须绑定所属密钥的标识，跨密钥的份额不能混用。

每次成功恢复都必须写入一条可查询的恢复审计事件。

销毁必须由策略名单中的全部保管人共同参与，缺一人也不得销毁。

批量处理中每个请求各自拆分、各自恢复，密钥之间不共享份额。

## 不变量

少于门限份数的任意份额组合永远不能恢复出主密钥。

同一保管人无法在同一密钥的恢复或销毁中贡献两份份额。

## 数据约定

split 返回一个封套字典，包含 key_id、threshold、holders 和 shares。threshold 是策略门限，holders 是保管人名单，shares 是按名单顺序生成的份额列表。

每份份额是字典，包含 key_id、holder、x、y、threshold 和 digest。key_id 是密钥标识，holder 是保管人，x 是份额坐标，y 是份额字节，threshold 是策略门限，digest 是份额摘要。同一主密钥的标识保持稳定。

recover 的门限参数只是调用方声明，策略门限以份额封套中的 threshold 为准，调用参数不得改变策略门限。声明值高于或低于策略门限都不改变判定，实际份额份数达到策略门限即可恢复，少于策略门限则必须拒绝。

恢复成功后会向模块级 AUDIT_LOG 追加事件。audit 也可以接收显式审计容器，容器是列表，或是带 events 列表的字典。

销毁策略是普通字典，holders 字段是必须全员参与的保管人名单，threshold 和 audit 字段可一并提供。

批量请求是字典序列，每项含 master，可选 holders 和 threshold。缺省值取自策略。返回字典的 results 字段按请求顺序保存每个密钥自己的封套。

validate_config 返回问题代码列表，合法配置返回空列表。问题代码包括 threshold_too_low、single_holder、duplicate_holders、threshold_exceeds_holders、audit_required、holders_required 和 invalid_holder。

## 公开接口

split 拆分主密钥并返回带策略信息的份额封套。

check_share 判断一份份额对指定保管人和密钥标识是否有效。

check_distinct 判断份额列表的保管人是否互不相同。

recover 按策略门限恢复主密钥，失败时抛出 ValueError。

audit 写入并返回一条恢复审计事件。

destroy 在全员参与时销毁份额并返回销毁结果。

validate_config 返回配置问题代码列表。

escrow_batch 批量拆分多个密钥并返回各自独立的封套。

## 运行

python -m pytest tests -q

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 密钥托管与门限恢复 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |